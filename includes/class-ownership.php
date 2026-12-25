<?php
/**
 * Daily check of who controls each WordPress.org plugin on the site.
 *
 * Records the author and contributor list the first time it sees a plugin, then
 * raises an alert when they change or the plugin disappears from the directory.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Ownership {

	const OPTION = 'patchova_ownership';
	const HOOK   = 'patchova_ownership_check';
	const API    = 'https://wordpress.org/plugins/wp-json/wp/v2/plugin?slug=';

	public static function init(): void {
		add_action( self::HOOK, array( __CLASS__, 'check_all' ) );
	}

	/** Activation: only schedule if the site owner already opted in (e.g. on reactivation). */
	public static function maybe_schedule(): void {
		if ( Settings::get()['ownership_check'] ) {
			self::schedule();
		}
	}

	public static function schedule(): void {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 300, 'daily', self::HOOK );
		}
	}

	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::HOOK );
	}

	public static function all(): array {
		$data = get_option( self::OPTION, array() );
		return is_array( $data ) ? $data : array();
	}

	public static function check_all(): void {
		if ( ! Settings::get()['ownership_check'] ) {
			return; // Turned off in Settings.
		}
		$data    = self::all();
		$changed = array();

		foreach ( array_keys( Core::plugins() ) as $plugin ) {
			$slug = dirname( $plugin );
			if ( '.' === $slug ) {
				continue;
			}
			$now = self::fetch( $slug );
			if ( null === $now ) {
				continue; // Network error: try again tomorrow.
			}

			$before = $data[ $plugin ] ?? null;
			$entry  = $before ?? array( 'alerts' => array() );
			if ( empty( $entry['first_seen'] ) ) {
				$entry['first_seen'] = time(); // History starts here: earlier changes can't be seen.
			}

			if ( $before ) {
				$alert = self::compare( $before, $now );
				if ( $alert ) {
					$entry['alerts'][] = array(
						'message' => $alert,
						'at'      => time(),
						'ack'     => false,
					);
					$changed[ $plugin ] = $alert;
				}
			}

			$entry['listed']       = $now['listed'];
			$entry['author']       = $now['author'];
			$entry['contributors'] = $now['contributors'];
			$entry['checked']      = time();
			$data[ $plugin ]       = $entry;
		}

		update_option( self::OPTION, $data, false );

		if ( $changed ) {
			Notifier::on_ownership_change( $changed );
		}
	}

	/** Unacknowledged alerts for a plugin, shaped as review findings. */
	public static function findings_for( string $plugin ): array {
		$entry = self::all()[ $plugin ] ?? null;
		$out   = array();
		foreach ( $entry['alerts'] ?? array() as $alert ) {
			if ( empty( $alert['ack'] ) ) {
				$out[] = array(
					'severity' => Scanner::HIGH,
					'rule'     => 'ownership',
					'file'     => '',
					'message'  => $alert['message'],
					'detail'   => gmdate( 'Y-m-d', (int) $alert['at'] ),
					'lines'    => array(),
				);
			}
		}
		return $out;
	}

	/** Mark a plugin's ownership alerts as seen (called when an admin approves an update). */
	public static function acknowledge( string $plugin ): void {
		$data = self::all();
		if ( empty( $data[ $plugin ]['alerts'] ) ) {
			return;
		}
		foreach ( $data[ $plugin ]['alerts'] as &$alert ) {
			$alert['ack'] = true;
		}
		unset( $alert );
		update_option( self::OPTION, $data, false );
	}

	/**
	 * What we know about a plugin's ownership history, for the review screen.
	 *
	 * @return array{watched:bool,listed:bool,first_seen:int,checked:int}
	 */
	public static function info( string $plugin ): array {
		$entry = self::all()[ $plugin ] ?? array();
		return array(
			'watched'    => ! empty( $entry ),
			'listed'     => ! empty( $entry['listed'] ),
			'first_seen' => (int) ( $entry['first_seen'] ?? 0 ),
			'checked'    => (int) ( $entry['checked'] ?? 0 ),
		);
	}

	/** Unacknowledged alerts across all plugins: plugin => [alerts]. */
	public static function open_alerts(): array {
		$out = array();
		foreach ( self::all() as $plugin => $entry ) {
			foreach ( $entry['alerts'] ?? array() as $alert ) {
				if ( empty( $alert['ack'] ) ) {
					$out[ $plugin ][] = $alert;
				}
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ */

	/** @return array{listed:bool,author:int,contributors:int[]}|null */
	private static function fetch( string $slug ): ?array {
		$res = wp_remote_get(
			self::API . rawurlencode( $slug ),
			array(
				'timeout'    => 10,
				// No site address or other site data: only the public plugin slug in the URL.
				'user-agent' => 'Patchova/' . PATCHOVA_VERSION,
			)
		);
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
			return null;
		}
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $body ) ) {
			return null;
		}
		if ( empty( $body[0] ) ) {
			return array( 'listed' => false, 'author' => 0, 'contributors' => array() );
		}
		$item         = $body[0];
		$contributors = array_map( 'intval', (array) ( $item['plugin_contributors'] ?? array() ) );
		sort( $contributors );
		return array(
			'listed'       => true,
			'author'       => (int) ( $item['author'] ?? 0 ),
			'contributors' => $contributors,
		);
	}

	private static function compare( array $before, array $now ): string {
		if ( ! empty( $before['listed'] ) && ! $now['listed'] ) {
			return __( 'This plugin is no longer listed on WordPress.org (it may have been closed for security reasons).', 'patchova' );
		}
		if ( empty( $before['listed'] ) || ! $now['listed'] ) {
			return '';
		}
		if ( (int) $before['author'] !== $now['author'] ) {
			return __( 'The WordPress.org owner of this plugin changed.', 'patchova' );
		}
		$added = array_diff( $now['contributors'], (array) $before['contributors'] );
		if ( $added ) {
			return __( 'New people were added to this plugin\'s contributor list on WordPress.org.', 'patchova' );
		}
		return '';
	}
}
