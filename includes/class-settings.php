<?php
/**
 * Site settings, stored in one non-autoloaded option.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Settings {

	const OPTION = 'patchova_settings';

	/** Rules that still hold a trusted plugin: trust is in the current owner, not whoever buys it next. */
	const ALWAYS_HOLD_RULES = array( 'owner-and-code', 'ownership', 'update-uri' );

	public static function defaults(): array {
		return array(
			'recipients'  => '',    // Comma-separated emails. Empty = site admin email.
			'email'       => true,  // Send alert emails at all.
			'hold_medium' => false, // Also hold "worth a look" updates.
			'trusted'     => array(), // Plugin files whose risky updates are flagged instead of held.
			'ownership_check' => false, // Daily check of plugin owners on WordPress.org. Opt-in: it contacts WordPress.org.
		);
	}

	public static function get(): array {
		$saved = get_option( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
	}

	/** Validate and save. Returns the stored settings. */
	public static function save( array $input ): array {
		$current = self::get();

		if ( array_key_exists( 'recipients', $input ) ) {
			$emails = array_filter( array_map( 'trim', explode( ',', (string) $input['recipients'] ) ) );
			$valid  = array_filter( array_map( 'sanitize_email', $emails ), 'is_email' );
			$current['recipients'] = implode( ', ', array_unique( $valid ) );
		}
		if ( array_key_exists( 'email', $input ) ) {
			$current['email'] = (bool) $input['email'];
		}
		if ( array_key_exists( 'ownership_check', $input ) ) {
			$current['ownership_check'] = (bool) $input['ownership_check'];
		}
		if ( array_key_exists( 'hold_medium', $input ) ) {
			$current['hold_medium'] = (bool) $input['hold_medium'];
		}
		if ( array_key_exists( 'trusted', $input ) ) {
			$installed            = array_keys( Core::plugins() );
			$current['trusted'] = array_values( array_intersect( array_map( 'strval', (array) $input['trusted'] ), $installed ) );
		}

		update_option( self::OPTION, $current, false );

		// Only contact WordPress.org once the site owner has turned the check on.
		if ( $current['ownership_check'] ) {
			Ownership::schedule();
		} else {
			Ownership::unschedule();
		}
		return $current;
	}

	/** Email addresses that receive alerts. */
	public static function recipients(): array {
		$list = array_filter( array_map( 'trim', explode( ',', self::get()['recipients'] ) ) );
		return $list ? $list : array( get_option( 'admin_email' ) );
	}

	public static function is_trusted( string $plugin ): bool {
		return in_array( $plugin, self::get()['trusted'], true );
	}

	/**
	 * Decide a review's status from its findings and the site settings.
	 */
	public static function status_for( string $plugin, array $findings ): string {
		$severity = Scanner::max_severity( $findings );
		if ( '' === $severity ) {
			return Store::CLEAN;
		}

		$holdable = $findings;
		if ( self::is_trusted( $plugin ) ) {
			$holdable = array_filter(
				$findings,
				static function ( $f ) {
					return in_array( $f['rule'], self::ALWAYS_HOLD_RULES, true );
				}
			);
		}
		$hold_level = Scanner::max_severity( $holdable );

		if ( Scanner::HIGH === $hold_level || ( Scanner::MEDIUM === $hold_level && self::get()['hold_medium'] ) ) {
			return Store::HELD;
		}
		return Scanner::LOW === $severity ? Store::CLEAN : Store::FLAGGED;
	}
}
