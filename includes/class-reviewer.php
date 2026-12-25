<?php
/**
 * Turns an update package into a stored review.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Reviewer {

	/** Extensions we read and run the rules on. Other new files only get the hidden-PHP check. */
	const SCAN_EXT = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phps', 'pht', 'phar', 'inc', 'js', 'mjs', 'htaccess', 'ini' );

	/**
	 * Review an update package that is already on disk.
	 *
	 * @param string $plugin   Plugin file, e.g. "akismet/akismet.php".
	 * @param string $version  Version being installed.
	 * @param string $zip_path Downloaded package.
	 */
	public static function review_package( string $plugin, string $version, string $zip_path ): array {
		return self::run( $zip_path, $plugin, $version );
	}

	/**
	 * Review a plugin zip being installed (uploaded, or installed from the directory).
	 * If a plugin with the same folder is already installed, it is reviewed like an update.
	 */
	public static function review_install( string $zip_path ): array {
		return self::run( $zip_path, '', '' );
	}

	/**
	 * Rules that hold a brand-new install. With no previous version to compare against,
	 * every network call is "new", so only signs of malware (not features) can hold it.
	 */
	const INSTALL_HOLD_RULES = array( 'hidden-php', 'sneaky-ext', 'server-config', 'blob', 'user-sql', 'dynamic-call', 'nulled', 'unchecked', 'package' );
	// Not here, though they hold updates: self-delete (cache drop-ins remove themselves) and
	// dev-include (source builds ship dev tooling). Both matter when an *update* adds them.
	// 'unchecked' and 'package' are here so padding a file or bending the zip can't hide the rest.

	/** Most findings stored with one review (the rest are summarised in the last one). */
	const MAX_STORED_FINDINGS = 500;

	/** Most files that get a side-by-side code view in one review. */
	const MAX_DIFFS = 20;

	/**
	 * CPU seconds the file checks may take. Real updates take a few seconds (Jetpack's 1,800
	 * changed files, about two). A package built to be slow is held when time runs out, rather
	 * than run into PHP's time limit, which WordPress raises only after the review.
	 */
	const MAX_SCAN_SECONDS = 20;

	private static function run( string $zip_path, string $plugin, string $version ): array {
		$review = array(
			'id'           => '',
			'plugin'       => $plugin,
			'mode'         => 'update',
			'name'         => $plugin,
			'from'         => '',
			'to'           => $version,
			'status'       => Store::CLEAN,
			'severity'     => '',
			'findings'     => array(),
			'counts'       => array( 'added' => 0, 'modified' => 0, 'removed' => 0 ),
			'files'        => array( 'added' => array(), 'modified' => array(), 'removed' => array() ),
			'diffs'        => array(),
			'package_sha1' => (string) sha1_file( $zip_path ),
			'created'      => time(),
			'notified'     => false,
			'error'        => '',
		);

		$new = null;
		try {
			// Reviewing can need more memory than the request started with. WordPress raises the
			// limit the same way before it unzips the update (unzip_file()), right after this review.
			wp_raise_memory_limit( 'admin' );

			// Read in memory: nothing from the package is written to disk here.
			$new = Differ::open_zip( $zip_path );

			// Installs: work out which plugin this zip is from its own files.
			if ( '' === $plugin ) {
				$main    = self::find_main_file( $new );
				$headers = Scanner::headers( $new->head( $main, 8192 ) );
				$version = '' !== $headers['Version'] ? $headers['Version'] : 'unknown-' . substr( $review['package_sha1'], 0, 8 );
				if ( '' === $main ) {
					// WordPress will refuse a zip without a plugin header, but review it anyway, as a
					// new plugin: a mistake in spotting the header must never skip the review.
					$plugin         = '' !== $new->slug() ? $new->slug() : 'upload';
					$review['mode'] = 'install';
				} else {
					$plugin = '' === $new->slug() ? $main : $new->slug() . '/' . $main;
					// Check the disk, not WordPress's cached plugin list (which can be stale mid-request).
					$review['mode'] = file_exists( self::plugin_path( $plugin ) ) ? 'replace' : 'install';
				}
				$review['plugin'] = $plugin;
				$review['to']     = $version;
				$review['name']   = '' !== $headers['Name'] ? $headers['Name'] : $plugin;
			}

			$review['id'] = Store::id( $plugin, $version );
			if ( 'install' !== $review['mode'] ) {
				$review['name'] = self::installed_name( $plugin );
				$review['from'] = self::installed_version( $plugin );
			}

			$old  = 'install' === $review['mode'] ? new Empty_Tree() : self::installed_tree( $plugin );
			$diff = Differ::compare( $old, $new );
			if ( ! $new->hashes() && $new->problems() ) {
				// The package couldn't be read at all (see problems()): it removes nothing.
				$diff = array(
					'added'    => array(),
					'modified' => array(),
					'removed'  => array(),
				);
			}

			$review['counts'] = array_map( 'count', $diff );
			$review['files']  = array_map(
				static function ( $list ) {
					return array_slice( $list, 0, 200 );
				},
				$diff
			);

			$findings = array();
			$kinds    = array();
			$added    = array_flip( $diff['added'] );
			// The plugin's own websites, from the installed version (an update can't add its own).
			$own   = 'install' === $review['mode'] ? array() : Scanner::vendor_domains( Scanner::headers( $old->head( basename( $plugin ), 8192 ) ) );
			$start = self::cpu_seconds();
			foreach ( array_merge( $diff['added'], $diff['modified'] ) as $rel ) {
				if ( self::cpu_seconds() - $start > self::MAX_SCAN_SECONDS ) {
					$findings[] = Scanner::package_problem( 'The update is too large for Patchova to check in time, so not every file was checked' );
					break;
				}
				$ext      = strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) );
				$is_added = isset( $added[ $rel ] );
				if ( ! in_array( $ext, self::SCAN_EXT, true ) && ! $is_added ) {
					continue;
				}
				$size = $new->size( $rel );
				if ( $size > Differ::MAX_SCAN_BYTES ) {
					Scanner::collect( $findings, $kinds, Scanner::too_large( $rel, $size, $new, $is_added ? null : $old ) );
					continue;
				}
				$new_code = $new->read( $rel );
				$old_code = $is_added ? '' : $old->read( $rel );
				Scanner::collect( $findings, $kinds, Scanner::scan_file( $rel, $new_code, $old_code, $own ) );
			}

			// A malformed zip, unusual file names or files that can't be read: whoever built the
			// package controls these, so they hold it rather than end the review with an error.
			foreach ( $new->problems() as $problem ) {
				$findings[] = Scanner::package_problem( $problem );
			}

			if ( 'install' === $review['mode'] ) {
				// Nothing to compare with: keep the findings, but only malware signs can hold it.
				foreach ( $findings as &$f ) {
					if ( Scanner::HIGH === $f['severity'] && ! in_array( $f['rule'], self::INSTALL_HOLD_RULES, true ) ) {
						$f['severity'] = Scanner::MEDIUM;
					}
				}
				unset( $f );
			} else {
				// Headers, readme, ownership alerts, the plugin's own domains, takeover pattern, changelog.
				$main     = basename( $plugin );
				$readme   = self::readme_name( $new );
				$findings = Scanner::finish(
					$findings,
					$main,
					$old->read( $main ),
					$new->read( $main ),
					$readme,
					$old->read( $readme ),
					$new->read( $readme ),
					Ownership::findings_for( $plugin )
				);
			}

			// The decision comes first. Nothing after this point may change or cancel it.
			$review['findings'] = self::sort_findings( $findings );
			$review['severity'] = Scanner::max_severity( $findings );
			$review['status']   = Settings::status_for( $plugin, $findings );

			// Keep the stored review small. Sorted most severe first, so only the least severe are cut.
			if ( count( $review['findings'] ) > self::MAX_STORED_FINDINGS ) {
				$rest = array_slice( $review['findings'], self::MAX_STORED_FINDINGS - 1 );
				$more = array(
					'severity' => Scanner::max_severity( $rest ),
					'rule'     => 'more',
					'file'     => '',
					'message'  => sprintf( '%d more findings (not listed)', count( $rest ) ),
					'detail'   => '',
					'lines'    => array(),
				);

				$review['findings'] = array_merge( array_slice( $review['findings'], 0, self::MAX_STORED_FINDINGS - 1 ), array( $more ) );
			}

			if ( Store::HELD === $review['status'] && Store::is_approved( $plugin, $version, $review['package_sha1'] ) ) {
				$review['status'] = Store::APPROVED;
			}

			// Side-by-side code views are a convenience: a failure here only loses the view.
			try {
				$review['diffs'] = self::diffs_for_flagged( $review['findings'], $old, $new ); // Most severe first.
			} catch ( \Throwable $e ) {
				$review['diffs'] = array();
			}
		} catch ( \Throwable $e ) {
			$review['status'] = Store::ERROR;
			$review['error']  = $e->getMessage();
			if ( '' === $review['id'] ) {
				$review['id']   = Store::id( 'upload', $review['package_sha1'] );
				$review['mode'] = 'install';
			}
		} finally {
			if ( $new ) {
				$new->close();
			}
		}

		/**
		 * Filter a finished review before it is stored. Lets add-ons add their own checks.
		 */
		$review = apply_filters( 'patchova_review', $review, $zip_path );

		// Keep the "already emailed" flag if we are re-reviewing the same package.
		$existing = Store::get( $review['id'] );
		if ( $existing && $existing['package_sha1'] === $review['package_sha1'] ) {
			$review['notified'] = ! empty( $existing['notified'] );
		}

		return Store::save( $review );
	}

	/**
	 * Download the pending update for a plugin and review it, without installing anything.
	 * Used by the "Review changes" button.
	 *
	 * @return array|\WP_Error
	 */
	public static function review_available_update( string $plugin ) {
		$update = self::available_update( $plugin );
		if ( ! $update || empty( $update->package ) ) {
			return new \WP_Error( 'patchova_no_package', __( 'No downloadable update is available for this plugin right now.', 'patchova' ) );
		}

		$tmp = Core::download( $update->package );
		if ( is_wp_error( $tmp ) ) {
			return $tmp;
		}
		$review = self::review_package( $plugin, (string) $update->new_version, $tmp );
		wp_delete_file( $tmp );
		return $review;
	}

	/** The update_plugins transient entry for a plugin, if any. */
	public static function available_update( string $plugin ) {
		$updates = get_site_transient( 'update_plugins' );
		return $updates->response[ $plugin ] ?? null;
	}

	/* ------------------------------------------------------------------ */

	/**
	 * The plugin's main file, found the way WordPress finds it after unpacking an upload
	 * (Plugin_Upgrader::check_package(), get_file_data()): the first root "*.php" file, in name
	 * order, whose first 8 KB have a "Plugin Name:" header. '' if there is none.
	 */
	public static function find_main_file( Tree $tree ): string {
		foreach ( array_keys( $tree->hashes() ) as $rel ) {
			// glob( '*.php' ) matches neither hidden files nor other cases of the extension.
			if ( false !== strpos( $rel, '/' ) || '.' === $rel[0] || '.php' !== substr( $rel, -4 ) ) {
				continue;
			}
			$head = str_replace( "\r", "\n", $tree->head( $rel, 8192 ) );
			$name = preg_match( '/^(?:[ \t]*<\?php)?[ \t\/*#@]*Plugin Name:(.*)$/mi', $head, $m ) && $m[1] ? trim( preg_replace( '/\s*(?:\*\/|\?>).*/', '', $m[1] ) ) : '';
			if ( ! empty( $name ) ) {
				return $rel;
			}
		}
		return '';
	}

	/**
	 * CPU time this PHP process has used, in seconds: what PHP's time limit counts on Linux, and
	 * unlike the clock, not slowed by other sites on a busy server. The clock if it isn't available.
	 */
	private static function cpu_seconds(): float {
		$usage = function_exists( 'getrusage' ) ? getrusage() : false;
		if ( ! is_array( $usage ) || ! isset( $usage['ru_utime.tv_sec'], $usage['ru_stime.tv_sec'] ) ) {
			return microtime( true );
		}
		return $usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec'] + ( $usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec'] ) / 1e6;
	}

	/** readme.txt, matched case-insensitively (some plugins ship README.txt). */
	public static function readme_name( Tree $tree ): string {
		foreach ( array_keys( $tree->hashes() ) as $rel ) {
			if ( 'readme.txt' === strtolower( $rel ) ) {
				return $rel;
			}
		}
		return 'readme.txt';
	}

	/** Absolute path of an installed plugin's main file, e.g. ".../plugins/akismet/akismet.php". */
	private static function plugin_path( string $plugin ): string {
		return trailingslashit( WP_PLUGIN_DIR ) . $plugin;
	}

	/**
	 * The installed copy of a plugin. For a single-file plugin this is just that file,
	 * so the comparison never pulls in the rest of the plugins folder.
	 */
	private static function installed_tree( string $plugin ): Tree {
		$main = self::plugin_path( $plugin );
		$dir  = plugin_dir_path( $main );
		if ( '.' === dirname( $plugin ) ) {
			return new Dir_Tree( $dir, basename( $plugin ) );
		}
		return new Dir_Tree( $dir, '', dirname( $plugin ) );
	}

	private static function installed_data( string $plugin ): array {
		$all = Core::plugins();
		return $all[ $plugin ] ?? array();
	}

	private static function installed_name( string $plugin ): string {
		$data = self::installed_data( $plugin );
		return $data['Name'] ?? $plugin;
	}

	private static function installed_version( string $plugin ): string {
		$data = self::installed_data( $plugin );
		return $data['Version'] ?? '';
	}

	/**
	 * Side-by-side HTML diffs (WordPress's own renderer, output is escaped) for files
	 * with medium or high findings, so the admin sees the exact code that changed.
	 */
	private static function diffs_for_flagged( array $findings, Tree $old_tree, Tree $new_tree ): array {
		$diffs  = array();
		$budget = 150000; // Bytes of diff HTML we are willing to store per review.
		$pairs  = self::DIFF_MAX_PAIRS; // Shared by all the views in this review.
		foreach ( $findings as $f ) {
			if ( $budget <= 0 || count( $diffs ) >= self::MAX_DIFFS ) {
				break; // Enough to look at; the file list and line numbers cover the rest.
			}
			if ( '' === $f['file'] || Scanner::LOW === $f['severity'] || isset( $diffs[ $f['file'] ] ) ) {
				continue;
			}
			$old = substr( $old_tree->read( $f['file'] ), 0, 300000 );
			$new = substr( $new_tree->read( $f['file'] ), 0, 300000 );
			if ( self::is_binary( $old ) || self::is_binary( $new ) ) {
				// Images etc. can't be shown as text. Show only the readable lines (where hidden code lives).
				$old = self::readable_lines( $old );
				$new = self::readable_lines( $new );
			}
			$html = self::clean_diff_html( self::side_by_side( $old, $new, $budget, $pairs ) );
			if ( strlen( $html ) > $budget ) {
				$html = ''; // Too big to store; the file list and line numbers still help.
			}
			$budget             -= strlen( $html );
			$diffs[ $f['file'] ] = $html;
		}
		return $diffs;
	}

	/** Most characters of one line shown in a side-by-side view. */
	const DIFF_MAX_LINE = 400;

	/** Most pairs of equal lines the diff engine may match up in one file (see line_matches()). */
	const DIFF_MAX_MATCHES = 1000000;

	/** Removed x added lines compared word by word, across one review (see side_by_side()). */
	const DIFF_MAX_PAIRS = 10000;

	/**
	 * A side-by-side view of two versions of a file, made with WordPress's diff classes like
	 * wp_text_diff(), or '' when it would be over $budget bytes (or there is no change).
	 *
	 * Those classes do work that crafted files can blow up: they pair up equal lines repeated on
	 * both sides, and compare every removed line with every added line of a change (one change of
	 * 400 x 400 lines takes about a minute and 1.5 GB). So views too big to keep are skipped before
	 * any work, long lines are shortened, and changes beyond the $pairs allowance are shown as
	 * plain removed and added lines, without word-by-word highlighting.
	 *
	 * @param string $old    Installed version.
	 * @param string $new    Update.
	 * @param int    $budget Bytes of HTML that may still be stored.
	 * @param int    $pairs  Removed x added lines that may still be compared. Reduced here.
	 */
	private static function side_by_side( string $old, string $new, int $budget, int &$pairs ): string {
		$old_lines = self::diff_lines( $old );
		$new_lines = self::diff_lines( $new );
		// Every line of both versions is shown, as context or as a change, in table rows of over
		// 100 bytes of markup each.
		$shown = max( strlen( implode( "\n", $old_lines ) ), strlen( implode( "\n", $new_lines ) ) );
		if ( $shown + 100 * max( count( $old_lines ), count( $new_lines ) ) > $budget ) {
			return '';
		}
		if ( self::line_matches( $old_lines, $new_lines ) > self::DIFF_MAX_MATCHES || ! Core::diff_classes() ) {
			return '';
		}
		$diff  = new \Text_Diff( 'auto', array( $old_lines, $new_lines ) );
		$edits = array();
		foreach ( $diff->getDiff() as $edit ) {
			if ( $edit instanceof \Text_Diff_Op_change ) {
				$cost = count( $edit->orig ) * count( $edit->final );
				if ( $cost > $pairs ) {
					$edits[] = new \Text_Diff_Op_delete( $edit->orig );
					$edits[] = new \Text_Diff_Op_add( $edit->final );
					continue;
				}
				$pairs -= $cost;
			}
			$edits[] = $edit;
		}
		$diff->_edits = $edits; // Text_Diff keeps its edits in this public property.
		$renderer     = new \WP_Text_Diff_Renderer_Table( array( 'show_split_view' => true ) );
		$rows         = (string) $renderer->render( $diff );
		if ( '' === $rows ) {
			return '';
		}
		// The table wp_text_diff() builds around the rows.
		return "<table class='diff is-split-view'>\n<thead><tr class='diff-sub-title'>\n\t<th>" . esc_html__( 'Installed', 'patchova' ) . "</th>\n\t<th>" . esc_html__( 'Update', 'patchova' ) . "</th>\n</tr>\n</thead>\n<tbody>\n" . $rows . "\n</tbody>\n</table>";
	}

	/** Lines of a file the way wp_text_diff() splits them, each cut to DIFF_MAX_LINE characters. */
	private static function diff_lines( string $text ): array {
		$lines = explode( "\n", normalize_whitespace( $text ) );
		foreach ( $lines as $i => $line ) {
			if ( strlen( $line ) > self::DIFF_MAX_LINE ) {
				$cut = self::DIFF_MAX_LINE;
				while ( $cut > 0 && 0x80 === ( ord( $line[ $cut ] ) & 0xC0 ) ) {
					--$cut; // Not in the middle of a UTF-8 character.
				}
				$lines[ $i ] = substr( $line, 0, $cut ) . ' …';
			}
		}
		return $lines;
	}

	/**
	 * Pairs of equal lines between two versions, leaving out the lines they start and end with in
	 * common: the work the diff engine does to line them up.
	 */
	private static function line_matches( array $old, array $new ): int {
		$start = 0;
		$o     = count( $old );
		$n     = count( $new );
		while ( $start < $o && $start < $n && $old[ $start ] === $new[ $start ] ) {
			++$start;
		}
		while ( $o > $start && $n > $start && $old[ $o - 1 ] === $new[ $n - 1 ] ) {
			--$o;
			--$n;
		}
		$counts = array_count_values( array_slice( $old, $start, $o - $start ) );
		$total  = 0;
		foreach ( array_count_values( array_slice( $new, $start, $n - $start ) ) as $line => $count ) {
			$total += $count * ( $counts[ $line ] ?? 0 );
		}
		return $total;
	}

	/**
	 * wp_text_diff() already escapes file contents. This second pass keeps only the
	 * table markup it produces, so the admin screen can never render anything else.
	 */
	public static function clean_diff_html( string $html ): string {
		$cell = array(
			'class'      => true,
			'aria-label' => true,
			'colspan'    => true,
		);
		return wp_kses(
			$html,
			array(
				'table'    => array( 'class' => true ),
				'colgroup' => array(),
				'col'      => array( 'class' => true ),
				'thead'    => array(),
				'tbody'    => array(),
				'tr'       => array( 'class' => true ),
				'th'       => $cell,
				'td'       => $cell,
				'del'      => array(),
				'ins'      => array(),
				'span'     => array(
					'class'       => true,
					'aria-hidden' => true,
				),
			)
		);
	}

	private static function is_binary( string $data ): bool {
		return false !== strpos( $data, "\0" ) || ( '' !== $data && ! preg_match( '//u', $data ) );
	}

	/** Lines of a binary file that look like text, e.g. PHP smuggled inside an image. */
	private static function readable_lines( string $data ): string {
		$out = array();
		foreach ( preg_split( '/\R/', $data ) as $line ) {
			$clean = preg_replace( '/[^\x09\x20-\x7E]/', '', $line );
			if ( strlen( $clean ) >= 8 && strlen( $clean ) > 0.8 * strlen( $line ) ) {
				$out[] = $clean;
			}
		}
		return implode( "\n", $out );
	}

	private static function sort_findings( array $findings ): array {
		$rank = array( Scanner::HIGH => 0, Scanner::MEDIUM => 1, Scanner::LOW => 2 );
		usort(
			$findings,
			static function ( $a, $b ) use ( $rank ) {
				return ( 'owner-and-code' === $b['rule'] ) <=> ( 'owner-and-code' === $a['rule'] )
					?: $rank[ $a['severity'] ] <=> $rank[ $b['severity'] ]
					?: strcmp( $a['file'], $b['file'] );
			}
		);
		return $findings;
	}
}
