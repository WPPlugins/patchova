<?php
/**
 * Admin page (Plugins → Patchova) that mounts the React review screen.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Admin {

	const SLUG = 'patchova';

	public static function init(): void {
		add_action( 'admin_init', array( __CLASS__, 'privacy_policy' ) );
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( PATCHOVA_FILE ), array( __CLASS__, 'action_links' ) );
	}

	public static function page_url(): string {
		return admin_url( 'plugins.php?page=' . self::SLUG );
	}

	public static function review_url( string $id ): string {
		return add_query_arg( 'review', $id, self::page_url() );
	}

	public static function scan_url( string $plugin ): string {
		return add_query_arg( 'scan', rawurlencode( $plugin ), self::page_url() );
	}

	public static function menu(): void {
		$held  = count( Store::held() ) + count( Ownership::open_alerts() );
		$title = __( 'Patchova', 'patchova' );
		if ( $held ) {
			$title .= ' <span class="awaiting-mod">' . (int) $held . '</span>';
		}
		add_plugins_page(
			__( 'Patchova', 'patchova' ),
			$title,
			'update_plugins',
			self::SLUG,
			array( __CLASS__, 'render' )
		);
	}

	public static function render(): void {
		echo '<div class="wrap"><div id="patchova-root"><p>' . esc_html__( 'Loading…', 'patchova' ) . '</p></div></div>';
	}

	public static function assets( string $hook ): void {
		if ( 'plugins_page_' . self::SLUG !== $hook ) {
			return;
		}
		$asset_file = PATCHOVA_DIR . 'build/index.asset.php';
		if ( ! file_exists( $asset_file ) ) {
			return; // Run `npm run build` first.
		}
		$asset = include $asset_file;

		wp_enqueue_script( 'patchova-admin', PATCHOVA_URL . 'build/index.js', $asset['dependencies'], $asset['version'], true );
		wp_set_script_translations( 'patchova-admin', 'patchova' );
		wp_enqueue_style( 'wp-components' );
		if ( file_exists( PATCHOVA_DIR . 'build/style-index.css' ) ) {
			wp_enqueue_style( 'patchova-admin', PATCHOVA_URL . 'build/style-index.css', array( 'wp-components' ), $asset['version'] );
			wp_style_add_data( 'patchova-admin', 'rtl', 'replace' );
		}

		// Initial screen state from the URL (?review=… or ?scan=…). Sanitised here, used only as lookup keys.
		wp_add_inline_script(
			'patchova-admin',
			'window.patchovaBoot = ' . wp_json_encode(
				array(
					'review' => isset( $_GET['review'] ) ? sanitize_key( wp_unslash( $_GET['review'] ) ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended
					'scan'   => isset( $_GET['scan'] ) ? sanitize_text_field( wp_unslash( $_GET['scan'] ) ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended
					'update' => self_admin_url( 'update-core.php' ),
					'upload' => self_admin_url( 'plugin-install.php?tab=upload' ),
					'view'   => isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : '', // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				)
			) . ';',
			'before'
		);
	}

	/** 5. Suggested text for Settings → Privacy → Policy Guide. */
	public static function privacy_policy(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$text = '<p class="privacy-policy-tutorial">' . esc_html__( 'Patchova runs in the admin area only and collects nothing from visitors.', 'patchova' ) . '</p>'
			. '<p>' . esc_html__( 'This site uses Patchova to check plugin updates before they are installed. If the administrator turns on ownership checks, once a day it asks WordPress.org who maintains each installed plugin, sending only the public names (slugs) of those plugins. No personal data about visitors or users is sent. Alerts about held updates are emailed to the site administrators.', 'patchova' ) . '</p>';
		wp_add_privacy_policy_content( 'Patchova', wp_kses_post( $text ) );
	}

	public static function action_links( array $links ): array {
		array_unshift( $links, '<a href="' . esc_url( self::page_url() ) . '">' . esc_html__( 'Reviews', 'patchova' ) . '</a>' );
		return $links;
	}
}
