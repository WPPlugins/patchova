<?php
/**
 * Stores review results in a single non-autoloaded option.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Store {

	const OPTION = 'patchova_reviews';
	const KEEP       = 50;
	const KEEP_DIFFS = 10;

	/** Review statuses. */
	const CLEAN    = 'clean';    // Nothing worth mentioning.
	const FLAGGED  = 'flagged';  // Medium/low findings, update allowed.
	const HELD     = 'held';     // High findings, update blocked until approved.
	const APPROVED = 'approved'; // Held, then approved by an admin.
	const ERROR    = 'error';    // Could not review.

	public static function id( string $plugin, string $version ): string {
		return substr( md5( $plugin . '|' . $version ), 0, 12 );
	}

	/** @return array<string,array> Newest first. */
	public static function all(): array {
		$reviews = get_option( self::OPTION, array() );
		return is_array( $reviews ) ? $reviews : array();
	}

	public static function get( string $id ): ?array {
		$all = self::all();
		return $all[ $id ] ?? null;
	}

	public static function find( string $plugin, string $version ): ?array {
		return self::get( self::id( $plugin, $version ) );
	}

	public static function save( array $review ): array {
		$all = self::all();
		unset( $all[ $review['id'] ] );
		$all = array( $review['id'] => $review ) + $all; // Newest first.
		$all = array_slice( $all, 0, self::KEEP, true );

		// Diff HTML is the bulky part: only the newest reviews keep it.
		$i = 0;
		foreach ( $all as $key => $r ) {
			if ( $i++ >= self::KEEP_DIFFS ) {
				$all[ $key ]['diffs'] = array();
			}
		}
		update_option( self::OPTION, $all, false );
		return $review;
	}

	public static function set_status( string $id, string $status ): ?array {
		$review = self::get( $id );
		if ( ! $review ) {
			return null;
		}
		$review['status']     = $status;
		$review['decided_by'] = get_current_user_id();
		$review['decided_at'] = time();
		return self::save( $review );
	}

	/** Reviews that currently block an update. */
	public static function held(): array {
		return array_filter(
			self::all(),
			static function ( $r ) {
				return self::HELD === $r['status'];
			}
		);
	}

	/**
	 * Has an admin approved exactly this package?
	 * Approval is pinned to the package hash, so a swapped zip gets reviewed again.
	 */
	public static function is_approved( string $plugin, string $version, string $sha1 ): bool {
		$r = self::find( $plugin, $version );
		return $r && self::APPROVED === $r['status'] && hash_equals( (string) $r['package_sha1'], $sha1 );
	}
}
