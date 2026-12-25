<?php
/**
 * Hooks into the WordPress updater so every plugin update is reviewed before it installs.
 *
 * Works for any update that goes through the core upgrader, including premium plugins
 * whose vendors feed packages into the standard update system.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Interceptor {

	public static function init(): void {
		add_filter( 'upgrader_pre_download', array( __CLASS__, 'pre_download' ), 20, 4 );
	}

	/**
	 * Download the package ourselves, review it, then either hand it back to the
	 * upgrader (so it is not downloaded twice) or stop the update.
	 *
	 * @param false|string|\WP_Error $reply
	 * @param string                 $package
	 * @param \WP_Upgrader           $upgrader
	 * @param array                  $hook_extra
	 * @return false|string|\WP_Error
	 */
	public static function pre_download( $reply, $package, $upgrader, $hook_extra = array() ) {
		if ( false !== $reply ) {
			return $reply; // Another plugin already handled the download.
		}
		if ( ! ( $upgrader instanceof \Plugin_Upgrader ) ) {
			return $reply; // Themes and core are not covered yet.
		}
		if ( empty( $hook_extra['plugin'] ) ) {
			if ( 'install' === ( $hook_extra['action'] ?? '' ) ) {
				return self::pre_install( $package, $upgrader );
			}
			return $reply;
		}

		$plugin = (string) $hook_extra['plugin'];

		if ( is_string( $package ) && ! preg_match( '#^(https?|ftp)://#i', $package ) && file_exists( $package ) ) {
			$file = $package; // Local package, e.g. an uploaded zip.
		} else {
			$upgrader->skin->feedback( 'downloading_package', esc_url( $package ) );
			$file = Core::download( $package );
			if ( is_wp_error( $file ) ) {
				return new \WP_Error( 'download_failed', $upgrader->strings['download_failed'] ?? 'Download failed.', $file->get_error_message() );
			}
		}

		$update  = Reviewer::available_update( $plugin );
		$version = $update && ! empty( $update->new_version ) ? (string) $update->new_version : 'unknown-' . substr( (string) sha1_file( $file ), 0, 8 );

		if ( method_exists( $upgrader->skin, 'feedback' ) ) {
			$upgrader->skin->feedback( __( 'Patchova is reviewing the changes&#8230;', 'patchova' ) );
		}

		$review = Reviewer::review_package( $plugin, $version, $file );

		if ( Store::HELD === $review['status'] ) {
			if ( $file !== $package ) {
				wp_delete_file( $file );
			}
			Notifier::on_hold( $review );
			return new \WP_Error(
				'patchova_held',
				sprintf(
					/* translators: 1: plugin name, 2: version, 3: review URL */
					__( 'Patchova held %1$s %2$s because it adds risky changes. <a href="%3$s">Review the changes</a> before installing.', 'patchova' ),
					esc_html( $review['name'] ),
					esc_html( $review['to'] ),
					esc_url( Admin::review_url( $review['id'] ) )
				)
			);
		}

		if ( Store::ERROR === $review['status'] ) {
			Notifier::on_error( $review );
			/**
			 * Block updates that could not be reviewed. Off by default so a broken
			 * review never stops a security fix from installing.
			 */
			if ( apply_filters( 'patchova_block_on_error', false, $review ) ) {
				if ( $file !== $package ) {
					wp_delete_file( $file );
				}
				return new \WP_Error( 'patchova_error', esc_html( $review['error'] ) );
			}
		}

		return $file; // Clean, flagged or approved: let the upgrader install our copy.
	}

	/**
	 * New installs: zips uploaded through Plugins → Add New → Upload (the usual way
	 * pirated "nulled" plugins with malware get onto a site) and installs from the directory.
	 *
	 * @return false|string|\WP_Error
	 */
	private static function pre_install( $package, $upgrader ) {
		$local = is_string( $package ) && ! preg_match( '#^(https?|ftp)://#i', $package ) && file_exists( $package );
		if ( $local ) {
			$file = $package;
		} else {
			$upgrader->skin->feedback( 'downloading_package', esc_url( $package ) );
			$file = Core::download( $package );
			if ( is_wp_error( $file ) ) {
				return new \WP_Error( 'download_failed', $upgrader->strings['download_failed'] ?? 'Download failed.', $file->get_error_message() );
			}
		}

		if ( method_exists( $upgrader->skin, 'feedback' ) ) {
			$upgrader->skin->feedback( __( 'Patchova is checking this plugin&#8230;', 'patchova' ) );
		}

		$review = Reviewer::review_install( $file );

		if ( Store::HELD === $review['status'] ) {
			if ( ! $local ) {
				wp_delete_file( $file );
			}
			return new \WP_Error(
				'patchova_held',
				sprintf(
					/* translators: 1: plugin name, 2: review URL */
					__( 'Patchova stopped the installation of %1$s because it contains signs of malware. <a href="%2$s">See what was found</a>. If you trust this file, approve it there and upload it again.', 'patchova' ),
					esc_html( $review['name'] ),
					esc_url( Admin::review_url( $review['id'] ) )
				)
			);
		}

		/** This filter is documented in pre_download() above. */
		if ( Store::ERROR === $review['status'] && apply_filters( 'patchova_block_on_error', false, $review ) ) {
			if ( ! $local ) {
				wp_delete_file( $file );
			}
			return new \WP_Error( 'patchova_error', esc_html( $review['error'] ) );
		}

		return $file;
	}
}
