<?php
/**
 * Tells the site owner what was found: Plugins screen badges, a notice on the
 * screens where updates happen, an admin bar counter and email for things that
 * happen while nobody is logged in (auto-updates, the daily ownership check).
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Notifier {

	const DISMISSED_META = 'patchova_dismissed_notice';

	public static function init(): void {
		add_action( 'load-plugins.php', array( __CLASS__, 'register_row_messages' ) );
		add_action( 'load-update-core.php', array( __CLASS__, 'register_row_messages' ) );
		add_action( 'admin_notices', array( __CLASS__, 'admin_notice' ) );
		add_action( 'admin_notices', array( __CLASS__, 'requirements_notice' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'notice_script' ) );
		add_action( 'admin_bar_menu', array( __CLASS__, 'admin_bar' ), 100 );
	}

	/* ---------- Plugins screen ---------- */

	public static function register_row_messages(): void {
		$updates = get_site_transient( 'update_plugins' );
		foreach ( array_keys( (array) ( $updates->response ?? array() ) ) as $plugin ) {
			add_action( 'in_plugin_update_message-' . $plugin, array( __CLASS__, 'row_message' ), 10, 2 );
		}
	}

	/**
	 * Shown inside the yellow "There is a new version" row.
	 *
	 * @param array  $plugin_data
	 * @param object $response
	 */
	public static function row_message( $plugin_data, $response ): void {
		if ( ! current_user_can( 'update_plugins' ) || empty( $response->plugin ) ) {
			return;
		}
		$review = Store::find( (string) $response->plugin, (string) ( $response->new_version ?? '' ) );

		if ( ! $review ) {
			printf(
				' <a href="%s" class="patchova-row-link">%s</a>',
				esc_url( Admin::scan_url( (string) $response->plugin ) ),
				esc_html__( 'Review changes before updating', 'patchova' )
			);
			return;
		}

		$labels = array(
			/* translators: %d: number of risky changes */
			Store::HELD     => array( '#b32d2e', __( 'On hold: %d risky change(s)', 'patchova' ) ),
			/* translators: %d: number of changes */
			Store::FLAGGED  => array( '#996800', __( '%d change(s) worth a look', 'patchova' ) ),
			Store::CLEAN    => array( '#00a32a', __( 'Reviewed: nothing risky found', 'patchova' ) ),
			Store::APPROVED => array( '#2271b1', __( 'Approved by an admin', 'patchova' ) ),
			Store::ERROR    => array( '#50575e', __( 'Could not be reviewed', 'patchova' ) ),
		);
		list( $color, $text ) = $labels[ $review['status'] ];
		$count                = count(
			array_filter(
				$review['findings'],
				static function ( $f ) {
					return Scanner::LOW !== $f['severity'];
				}
			)
		);

		printf(
			' <a href="%1$s" style="color:%2$s;font-weight:600">&#9888; %3$s</a>',
			esc_url( Admin::review_url( $review['id'] ) ),
			esc_attr( $color ),
			esc_html( sprintf( $text, $count ) )
		);
	}

	/* ---------- Missing requirement: the PHP zip extension ---------- */

	/**
	 * Patchova reads update packages with PHP's ZipArchive. If the host has not
	 * enabled the zip extension, say so plainly instead of failing quietly.
	 */
	public static function requirements_notice(): void {
		if ( class_exists( '\ZipArchive' ) || ! current_user_can( 'update_plugins' ) ) {
			return;
		}
		$screen = get_current_screen();
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins', 'update-core', 'plugins_page_' . Admin::SLUG ), true ) ) {
			return;
		}
		printf(
			'<div class="notice notice-error"><p><strong>%s</strong> %s</p></div>',
			esc_html__( 'Patchova cannot review updates yet.', 'patchova' ),
			esc_html__( 'It needs the PHP zip extension (ZipArchive), which is not enabled on this server. Until your host enables it, plugin updates install without a review.', 'patchova' )
		);
	}

	/* ---------- Admin notice (only on screens where updates happen) ---------- */

	public static function admin_notice(): void {
		$key = self::notice_to_show();
		if ( null === $key ) {
			return;
		}
		$held   = Store::held();
		$owners = Ownership::open_alerts();

		echo '<div id="patchova-notice" class="notice notice-warning is-dismissible" data-key="' . esc_attr( $key ) . '"><p><strong>' . esc_html__( 'Patchova', 'patchova' ) . '</strong></p><ul style="list-style:disc;margin-left:20px">';
		foreach ( $held as $r ) {
			printf(
				'<li>%s <a href="%s">%s</a></li>',
				esc_html(
					'install' === ( $r['mode'] ?? 'update' )
						? sprintf( /* translators: 1: plugin, 2: version */ __( '%1$s %2$s was not installed because it contains signs of malware.', 'patchova' ), $r['name'], $r['to'] )
						: sprintf( /* translators: 1: plugin, 2: version */ __( '%1$s %2$s is on hold because it adds risky changes.', 'patchova' ), $r['name'], $r['to'] )
				),
				esc_url( Admin::review_url( $r['id'] ) ),
				esc_html__( 'Review', 'patchova' )
			);
		}
		foreach ( $owners as $plugin => $alerts ) {
			$last = end( $alerts );
			printf( '<li><strong>%s:</strong> %s</li>', esc_html( self::plugin_name( $plugin ) ), esc_html( $last['message'] ) );
		}
		echo '</ul></div>';
	}

	/**
	 * Key of the notice to show on this screen, or null when there is none:
	 * wrong screen, no permission, nothing held, or already dismissed with nothing new since.
	 */
	private static function notice_to_show(): ?string {
		if ( ! current_user_can( 'update_plugins' ) ) {
			return null;
		}
		$screen = get_current_screen();
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins', 'update-core' ), true ) ) {
			return null;
		}
		$held   = Store::held();
		$owners = Ownership::open_alerts();
		if ( ! $held && ! $owners ) {
			return null;
		}
		$key = self::notice_key( $held, $owners );
		if ( get_user_meta( get_current_user_id(), self::DISMISSED_META, true ) === $key ) {
			return null; // Dismissed, and nothing new since. The menu and admin bar counters still show it.
		}
		return $key;
	}

	/** Changes whenever the set of held updates or ownership alerts changes. */
	private static function notice_key( array $held, array $owners ): string {
		return md5( wp_json_encode( array( array_keys( $held ), array_keys( $owners ) ) ) );
	}

	/** Remember the dismissal so the notice stays hidden until something new is held. */
	public static function notice_script( string $hook ): void {
		// Only load the dismiss handler when the notice will actually be shown.
		if ( ! in_array( $hook, array( 'index.php', 'plugins.php', 'update-core.php' ), true ) || null === self::notice_to_show() ) {
			return;
		}
		wp_enqueue_script( 'wp-api-fetch' );
		wp_add_inline_script(
			'wp-api-fetch',
			"document.addEventListener( 'click', function ( e ) {
				var n = e.target.closest && e.target.closest( '#patchova-notice .notice-dismiss' );
				if ( ! n ) { return; }
				wp.apiFetch( { path: '/patchova/v1/notice/dismiss', method: 'POST', data: { key: document.getElementById( 'patchova-notice' ).dataset.key } } );
			} );"
		);
	}

	/* ---------- Admin bar counter ---------- */

	public static function admin_bar( \WP_Admin_Bar $bar ): void {
		if ( ! current_user_can( 'update_plugins' ) ) {
			return;
		}
		$count = count( Store::held() ) + count( Ownership::open_alerts() );
		if ( ! $count ) {
			return;
		}
		$bar->add_node(
			array(
				'id'    => 'patchova',
				'title' => '<span class="ab-icon dashicons dashicons-shield" style="top:2px"></span><span class="ab-label">' . (int) $count . '</span>',
				'href'  => Admin::page_url(),
				'meta'  => array( 'title' => __( 'Updates needing your review', 'patchova' ) ),
			)
		);
	}

	/* ---------- Email ---------- */

	public static function on_hold( array $review ): void {
		if ( ! empty( $review['notified'] ) ) {
			return;
		}
		$lines = array(
			sprintf( /* translators: 1: plugin, 2: version, 3: site */ __( '%1$s %2$s was held on %3$s because the update adds risky changes:', 'patchova' ), $review['name'], $review['to'], home_url() ),
			'',
		);
		foreach ( $review['findings'] as $f ) {
			if ( Scanner::HIGH === $f['severity'] ) {
				$lines[] = '- ' . $f['message'] . ( $f['file'] ? ' (' . $f['file'] . ')' : '' );
			}
		}
		$lines[] = '';
		$lines[] = __( 'Nothing was installed. Review the changes and decide:', 'patchova' );
		$lines[] = Admin::review_url( $review['id'] );

		self::mail(
			/* translators: 1: plugin, 2: version */
			sprintf( __( 'Update held: %1$s %2$s', 'patchova' ), $review['name'], $review['to'] ),
			$lines
		);

		$review['notified'] = true;
		Store::save( $review );
	}

	public static function on_error( array $review ): void {
		// Errors are shown on the Plugins screen and review page. No email: they are noisy and rarely urgent.
	}

	/** @param array<string,string> $changed plugin => message */
	public static function on_ownership_change( array $changed ): void {
		$lines = array( sprintf( /* translators: %s: site */ __( 'Ownership changes found on %s:', 'patchova' ), home_url() ), '' );
		foreach ( $changed as $plugin => $message ) {
			$lines[] = '- ' . self::plugin_name( $plugin ) . ': ' . $message;
		}
		$lines[] = '';
		$lines[] = __( 'Most ownership changes are harmless, but the next update from these plugins deserves a careful look. Patchova will hold it for review.', 'patchova' );
		$lines[] = Admin::page_url();

		self::mail( __( 'Plugin ownership changed', 'patchova' ), $lines );
	}

	private static function mail( string $subject, array $lines ): void {
		if ( ! Settings::get()['email'] ) {
			return;
		}
		/** Filter who receives alerts. Defaults to the addresses in Settings, else the site admin email. */
		$to = apply_filters( 'patchova_alert_recipients', Settings::recipients() );
		wp_mail( $to, '[' . wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) . '] ' . $subject, implode( "\n", $lines ) );
	}

	private static function plugin_name( string $plugin ): string {
		$all = Core::plugins();
		return $all[ $plugin ]['Name'] ?? $plugin;
	}
}
