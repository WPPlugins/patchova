<?php
/**
 * REST endpoints used by the React review screen.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Rest {

	const NS = 'patchova/v1';

	public static function init(): void {
		add_action( 'rest_api_init', array( __CLASS__, 'routes' ) );
	}

	public static function routes(): void {
		$can = static function () {
			return current_user_can( 'update_plugins' );
		};
		$id_arg = array(
			'id' => array(
				'type'    => 'string',
				'pattern' => '^[a-f0-9]{12}$',
			),
		);

		register_rest_route(
			self::NS,
			'/state',
			array(
				'methods'             => 'GET',
				'callback'            => array( __CLASS__, 'state' ),
				'permission_callback' => $can,
			)
		);

		register_rest_route(
			self::NS,
			'/scan',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'scan' ),
				'permission_callback' => $can,
				'args'                => array(
					'plugin' => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => array( __CLASS__, 'sanitize_plugin' ),
					),
				),
			)
		);

		register_rest_route(
			self::NS,
			'/reviews/(?P<id>[a-f0-9]{12})/approve',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'approve' ),
				'permission_callback' => $can,
				'args'                => $id_arg,
			)
		);

		register_rest_route(
			self::NS,
			'/reviews/(?P<id>[a-f0-9]{12})/hold',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'hold' ),
				'permission_callback' => $can,
				'args'                => $id_arg,
			)
		);

		register_rest_route(
			self::NS,
			'/settings',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'save_settings' ),
				'permission_callback' => $can,
				'args'                => array(
					'recipients'      => array(
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					),
					'email'           => array(
						'type'              => 'boolean',
						'sanitize_callback' => 'rest_sanitize_boolean',
					),
					'hold_medium'     => array(
						'type'              => 'boolean',
						'sanitize_callback' => 'rest_sanitize_boolean',
					),
					'ownership_check' => array(
						'type'              => 'boolean',
						'sanitize_callback' => 'rest_sanitize_boolean',
					),
					'trusted'         => array(
						'type'              => 'array',
						'items'             => array( 'type' => 'string' ),
						'sanitize_callback' => array( __CLASS__, 'sanitize_plugin_list' ),
					),
				),
			)
		);

		register_rest_route(
			self::NS,
			'/notice/dismiss',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'dismiss_notice' ),
				'permission_callback' => $can,
				'args'                => array(
					'key' => array(
						'type'    => 'string',
						'pattern' => '^[a-f0-9]{32}$',
					),
				),
			)
		);

		register_rest_route(
			self::NS,
			'/ownership/ack',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'ack_ownership' ),
				'permission_callback' => $can,
				'args'                => array(
					'plugin' => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => array( __CLASS__, 'sanitize_plugin' ),
					),
				),
			)
		);
	}

	/** Everything the review screen needs in one call. */
	public static function state(): \WP_REST_Response {
		$plugins = Core::plugins();
		$updates = get_site_transient( 'update_plugins' );

		$pending = array();
		foreach ( (array) ( $updates->response ?? array() ) as $plugin => $u ) {
			$review    = Store::find( $plugin, (string) ( $u->new_version ?? '' ) );
			$pending[] = array(
				'plugin'      => $plugin,
				'name'        => $plugins[ $plugin ]['Name'] ?? $plugin,
				'from'        => $plugins[ $plugin ]['Version'] ?? '',
				'to'          => (string) ( $u->new_version ?? '' ),
				'has_package' => ! empty( $u->package ),
				'review_id'   => $review['id'] ?? null,
				'status'      => $review['status'] ?? null,
			);
		}

		$ownership = array();
		foreach ( Ownership::open_alerts() as $plugin => $alerts ) {
			$ownership[] = array(
				'plugin' => $plugin,
				'name'   => $plugins[ $plugin ]['Name'] ?? $plugin,
				'alerts' => $alerts,
			);
		}

		$history = array();
		foreach ( array_keys( $plugins ) as $plugin ) {
			$history[ $plugin ] = Ownership::info( $plugin );
		}

		return rest_ensure_response(
			array(
				'pending'   => $pending,
				'reviews'   => array_values( Store::all() ),
				'ownership' => $ownership,
				'history'   => $history,
				'settings'  => Settings::get(),
				'plugins'   => array_map(
					static function ( $file, $data ) {
						return array( 'plugin' => $file, 'name' => $data['Name'] );
					},
					array_keys( $plugins ),
					array_values( $plugins )
				),
				'admin_email' => get_option( 'admin_email' ),
			)
		);
	}

	/** Hide the dashboard notice for this user until something new is held. */
	public static function dismiss_notice( \WP_REST_Request $req ): \WP_REST_Response {
		update_user_meta( get_current_user_id(), Notifier::DISMISSED_META, (string) $req['key'] );
		return rest_ensure_response( array( 'ok' => true ) );
	}

	public static function save_settings( \WP_REST_Request $req ) {
		$input = array();
		foreach ( array( 'recipients', 'email', 'hold_medium', 'trusted', 'ownership_check' ) as $key ) {
			if ( $req->has_param( $key ) ) {
				$input[ $key ] = $req->get_param( $key );
			}
		}
		return rest_ensure_response( Settings::save( $input ) );
	}

	public static function scan( \WP_REST_Request $req ) {
		$plugin = self::valid_plugin( (string) $req['plugin'] );
		if ( is_wp_error( $plugin ) ) {
			return $plugin;
		}
		$review = Reviewer::review_available_update( $plugin );
		return is_wp_error( $review ) ? $review : rest_ensure_response( $review );
	}

	public static function approve( \WP_REST_Request $req ) {
		$review = Store::get( (string) $req['id'] );
		if ( ! $review ) {
			return new \WP_Error( 'patchova_not_found', __( 'Review not found.', 'patchova' ), array( 'status' => 404 ) );
		}
		Ownership::acknowledge( $review['plugin'] );
		return rest_ensure_response( Store::set_status( $review['id'], Store::APPROVED ) );
	}

	public static function hold( \WP_REST_Request $req ) {
		$review = Store::get( (string) $req['id'] );
		if ( ! $review ) {
			return new \WP_Error( 'patchova_not_found', __( 'Review not found.', 'patchova' ), array( 'status' => 404 ) );
		}
		return rest_ensure_response( Store::set_status( $review['id'], Store::HELD ) );
	}

	public static function ack_ownership( \WP_REST_Request $req ) {
		$plugin = self::valid_plugin( (string) $req['plugin'] );
		if ( is_wp_error( $plugin ) ) {
			return $plugin;
		}
		Ownership::acknowledge( $plugin );
		return rest_ensure_response( array( 'ok' => true ) );
	}

	/** A plugin basename such as "my-plugin/my-plugin.php". */
	public static function sanitize_plugin( $value ): string {
		return plugin_basename( sanitize_text_field( (string) $value ) );
	}

	public static function sanitize_plugin_list( $value ): array {
		return array_values( array_map( array( __CLASS__, 'sanitize_plugin' ), (array) $value ) );
	}

	/** Only accept plugin files that are actually installed. */
	private static function valid_plugin( string $plugin ) {
		if ( ! array_key_exists( $plugin, Core::plugins() ) ) {
			return new \WP_Error( 'patchova_bad_plugin', __( 'Unknown plugin.', 'patchova' ), array( 'status' => 400 ) );
		}
		return $plugin;
	}
}
