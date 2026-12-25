<?php
/**
 * Diff-aware risk rules.
 *
 * Every rule compares the old and new version of a file and only reports what the
 * update ADDS. Legitimate plugins use base64_decode or wp_remote_post all the time;
 * what matters is a release that suddenly starts doing it.
 *
 * Pure PHP, no WordPress dependencies, so it can be unit tested.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Scanner {

	const HIGH   = 'high';
	const MEDIUM = 'medium';
	const LOW    = 'low';

	/**
	 * Function calls worth reporting when an update adds them.
	 * name => [ severity, group, plain-English explanation ]
	 */
	const CALL_RULES = array(
		'shell_exec'          => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'exec'                => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'system'              => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'passthru'            => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'popen'               => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'proc_open'           => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'pcntl_exec'          => array( self::HIGH, 'shell', 'Runs commands on the server' ),
		'create_function'     => array( self::HIGH, 'dynamic-code', 'Builds and runs code from a string' ),
		// Shops and membership plugins create accounts and log customers in all the time.
		// These become HIGH only with backdoor signs (see scan_file).
		'wp_create_user'      => array( self::MEDIUM, 'users', 'Creates WordPress user accounts' ),
		'wp_insert_user'      => array( self::MEDIUM, 'users', 'Creates WordPress user accounts' ),
		'wp_set_auth_cookie'  => array( self::MEDIUM, 'login', 'Logs someone in without a password' ),
		'wp_set_current_user' => array( self::LOW, 'login', 'Switches the current user for this request' ),
		'add_role'            => array( self::MEDIUM, 'roles', 'Creates or changes user roles' ),
		'add_cap'             => array( self::MEDIUM, 'roles', 'Gives extra permissions to a role or user' ),
		'set_role'            => array( self::MEDIUM, 'roles', 'Changes a user\'s role' ),
		'assert'              => array( self::MEDIUM, 'dynamic-code', 'Can run code from a string' ),
		'base64_decode'       => array( self::MEDIUM, 'decode', 'Decodes hidden or packed data' ),
		'gzinflate'           => array( self::MEDIUM, 'decode', 'Decodes hidden or packed data' ),
		'gzuncompress'        => array( self::MEDIUM, 'decode', 'Decodes hidden or packed data' ),
		'str_rot13'           => array( self::MEDIUM, 'decode', 'Decodes hidden or packed data' ),
		'hex2bin'             => array( self::MEDIUM, 'decode', 'Decodes hidden or packed data' ),
		'unserialize'         => array( self::MEDIUM, 'unserialize', 'Unserializes data (a common backdoor entry point)' ),
		'wp_remote_post'      => array( self::MEDIUM, 'network', 'Sends data to another server' ),
		'wp_safe_remote_post' => array( self::MEDIUM, 'network', 'Sends data to another server' ),
		'wp_remote_request'   => array( self::MEDIUM, 'network', 'Talks to another server' ),
		'wp_remote_get'       => array( self::LOW, 'network', 'Fetches data from another server' ),
		'curl_exec'           => array( self::MEDIUM, 'network', 'Talks to another server' ),
		'fsockopen'           => array( self::MEDIUM, 'network', 'Opens a raw network connection' ),
		'stream_socket_client'=> array( self::MEDIUM, 'network', 'Opens a raw network connection' ),
		'file_put_contents'   => array( self::LOW, 'write', 'Writes files to disk' ),
	);

	/**
	 * Domains (and their subdomains) that are WordPress infrastructure or documentation
	 * placeholders. New references to these are not reported.
	 */
	const HOST_ALLOWLIST = array(
		'wordpress.org', 'wordpress.com', 'wp.com', 'w.org', 'wp.org', 'gravatar.com',
		'gnu.org', 'php.net', 'schema.org', 'w3.org', 'opensource.org', 'creativecommons.org',
		'mozilla.org', 'webkit.org', 'chromium.org', 'caniuse.com', 'stackoverflow.com', 'example.com', 'example.org', 'example.net', 'localhost',
	);

	/** File types that never legitimately contain PHP code. */
	const NEVER_PHP_EXT = array(
		'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'avif', 'tif', 'tiff',
		'woff', 'woff2', 'ttf', 'otf', 'eot', 'css', 'mp3', 'mp4', 'webm', 'ogg', 'wav', 'pdf', 'zip', 'gz', 'map', 'log',
	);

	/** Test suites, CI config and build tooling. */
	const DEV_PATH = '#(^|/)(tests?|__tests__|e2e|specs?|fixtures|phpunit|\.github|\.circleci|\.wordpress-org|bin|node_modules)(/|$)|[.\-_](test|spec)\.[cm]?[jt]sx?$|[\-_]test\.php$#i';

	/** PHPUnit's naming convention, case-sensitive so "latest.php" or "contest.php" don't match. */
	const DEV_FILE_CASE = '#(^|/)[A-Za-z0-9_]*[a-z0-9]Test\.php$|(^|/)TestCase\.php$#';

	/** Extensions that run as PHP on many servers but are not ".php". */
	const SNEAKY_PHP_EXT = array( 'phtml', 'php3', 'php4', 'php5', 'php7', 'phps', 'pht', 'phar', 'inc' );

	/** Server config files that can make other files run as PHP, or add code to every request. */
	const SERVER_CONFIG = array( '.htaccess', '.user.ini', 'php.ini' );

	/**
	 * PHP code in a file type that never has any. It must look like code: large images contain
	 * the bytes "<?=" by pure chance. A match is never longer than about 210 bytes, so a large
	 * file can be checked a piece at a time (see stream_has_php()).
	 */
	const HIDDEN_PHP = '/<\?php\s[^\n]{0,200}?[$(;]|<\?=\s{0,64}+(?:\$[A-Za-z_]|\s)/i';

	/**
	 * Runs of characters PHP never splits into more than one token: spaces, tabs and line
	 * breaks, digits, or letters, plus any other single character (see fits_in_memory()).
	 */
	const UNITS = '/[ \t\n\r]+|\d+|[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*|[^ \t\n\rA-Za-z0-9_\x80-\xff]/';

	/** Bytes of code tokenized at a time when counting tokens (see token_memory()). */
	const TOKENIZE_CHUNK = 32768;

	/**
	 * Most reading PHP's tokenizer may do on heredocs, counted as heredocs x file size. It reads
	 * ahead through each heredoc to find its end, and again for every heredoc nested inside another.
	 */
	const MAX_HEREDOC_SCAN = 268435456; // 256 MB.

	/** Most bytes the compressed blobs in one file are unpacked to, together (2 MB). */
	const MAX_UNPACK_BYTES = 2097152;

	/** Bytes of compressed data unpacked per step (see unpack()). */
	const UNPACK_STEP = 16;

	/** Tokens the lookaheads in analyse_php() may read, per token in the file. */
	const LOOKAHEAD_PER_TOKEN = 20;

	/** New-address findings listed one by one per file and severity; the rest are summarised. */
	const MAX_HOSTS_PER_FILE = 50;

	/** Findings kept per rule and severity in one review; the rest are summarised (see collect()). */
	const MAX_PER_KIND = 200;

	/**
	 * Scan one file that the update added or modified.
	 *
	 * @param string $rel         Path inside the plugin, for messages.
	 * @param string $new_code    Contents in the update.
	 * @param string $old_code    Contents currently installed ('' for new files).
	 * @param array  $own_domains The plugin's own websites, from vendor_domains(). New addresses
	 *                            there are not reported.
	 * @return array[] Findings.
	 */
	public static function scan_file( string $rel, string $new_code, string $old_code, array $own_domains = array() ): array {
		$findings = array();
		$ext      = strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) );
		$base     = strtolower( basename( $rel ) );
		$is_php   = 'php' === $ext || in_array( $ext, self::SNEAKY_PHP_EXT, true );
		$is_js    = in_array( $ext, array( 'js', 'mjs' ), true );
		$is_dev   = self::is_dev_path( $rel );

		// PHP hiding in a file type that should never contain any (images, fonts, CSS...).
		if ( in_array( $ext, self::NEVER_PHP_EXT, true ) && self::has_php( $new_code ) && ! self::has_php( $old_code ) ) {
			$findings[] = self::finding( self::HIGH, 'hidden-php', $rel, 'A .' . $ext . ' file contains PHP code' );
		}

		if ( in_array( $ext, self::SNEAKY_PHP_EXT, true ) && 'inc' !== $ext && '' === $old_code ) {
			$findings[] = self::finding( 'phtml' === $ext ? self::MEDIUM : self::HIGH, 'sneaky-ext', $rel, 'Adds a file with an unusual PHP extension (.' . $ext . ')' );
		}

		// Server config that makes other files run as PHP, or injects code into every request.
		if ( in_array( $base, self::SERVER_CONFIG, true ) ) {
			$pattern = '/\b(AddHandler|SetHandler|AddType|auto_prepend_file|auto_append_file|php_value|php_flag)\b/i';
			if ( preg_match_all( $pattern, $new_code ) > preg_match_all( $pattern, $old_code ) ) {
				$findings[] = self::finding( self::HIGH, 'server-config', $rel, 'Changes server settings that control how PHP runs' );
			}
		}

		$gained_network = false;

		if ( $is_php ) {
			$new = self::analyse_php( $new_code );
			$old = self::analyse_php( $old_code );
			if ( $new['unchecked'] || $old['unchecked'] ) {
				// Too big or too complex to read safely. Report it rather than skip it quietly, so
				// padding a file can't be used to slip code past the review.
				$findings[] = self::finding( self::HIGH, 'unchecked', $rel, $new['unchecked'] ? $new['unchecked'] : $old['unchecked'], self::megabytes( max( strlen( $new_code ), strlen( $old_code ) ) ) );
				$new        = self::analyse_php( '' );
				$old        = $new;
			}

			foreach ( $new['calls'] as $fn => $lines ) {
				$added = count( $lines ) - count( $old['calls'][ $fn ] ?? array() );
				if ( $added <= 0 ) {
					continue;
				}
				list( $severity, $group, $why ) = self::CALL_RULES[ $fn ];
				if ( 'network' === $group && 'wp_remote_get' !== $fn ) {
					$gained_network = true;
				}
				$findings[] = self::finding( $severity, $group, $rel, $why, $fn . '() +' . $added, $lines );
			}

			if ( $new['eval'] > $old['eval'] ) {
				$findings[] = self::finding( self::HIGH, 'dynamic-code', $rel, 'Runs code built from a string (eval)', 'eval +' . ( $new['eval'] - $old['eval'] ), $new['eval_lines'] );
			}
			if ( $new['backticks'] > $old['backticks'] ) {
				$findings[] = self::finding( self::HIGH, 'shell', $rel, 'Runs commands on the server (backtick operator)' );
			}
			// Runtime code that starts loading files from a test folder: a place reviewers skip.
			if ( ! $is_dev && count( $new['dev_includes'] ) > count( $old['dev_includes'] ) ) {
				$findings[] = self::finding( self::HIGH, 'dev-include', $rel, 'Loads code from a test or development folder', '', $new['dev_includes'] );
			}

			// Decoding and unserializing are everyday operations on their own. Backdoors pair them
			// with data that arrives from the internet or from a visitor, so judge them in context.
			$gained = static function ( string $key ) use ( $new, $old ): bool {
				return count( $new[ $key ] ) > count( $old[ $key ] );
			};

			// Did this file gain a way to receive data from another server?
			// file_get_contents()/fopen() count when the file talks about a remote URL
			// (the Essential Plugin backdoor fetched its payload with file_get_contents).
			$gained_remote = false;
			foreach ( array( 'wp_remote_get', 'wp_remote_post', 'wp_safe_remote_post', 'wp_remote_request', 'curl_exec', 'fsockopen', 'stream_socket_client' ) as $fn ) {
				$gained_remote = $gained_remote || count( $new['calls'][ $fn ] ?? array() ) > count( $old['calls'][ $fn ] ?? array() );
			}
			if ( $gained( 'fetch' ) ) {
				$gained_remote  = true;
				$gained_network = true;
				$findings[]     = self::finding( self::MEDIUM, 'network', $rel, 'Downloads data from another server', 'file_get_contents/fopen +' . ( count( $new['fetch'] ) - count( $old['fetch'] ) ), $new['fetch'] );
			}
			$gained_input       = $gained( 'input' );
			$gained_unserialize = count( $new['calls']['unserialize'] ?? array() ) > count( $old['calls']['unserialize'] ?? array() );
			$tainted            = $gained_remote || $gained_input;

			$backdoorish = $gained_remote || $gained_unserialize;
			foreach ( $findings as &$f ) {
				if ( 'users' === $f['rule'] && $f['file'] === $rel && ( $gained( 'admin_literal' ) || $backdoorish ) ) {
					$f['severity'] = self::HIGH;
					$f['message']  = $gained( 'admin_literal' ) ? 'Creates user accounts and mentions the administrator role' : 'Creates user accounts in code that also talks to another server';
				} elseif ( 'login' === $f['rule'] && $f['file'] === $rel && ( $gained( 'fixed_login' ) || $backdoorish ) ) {
					$f['severity'] = self::HIGH;
					$f['message']  = $gained( 'fixed_login' ) ? 'Logs in as a fixed user without a password' : 'Logs someone in, in code that also talks to another server';
				} elseif ( 'decode' === $f['rule'] && $f['file'] === $rel ) {
					$f['severity'] = $tainted ? self::MEDIUM : self::LOW;
				} elseif ( 'unserialize' === $f['rule'] && $f['file'] === $rel ) {
					if ( $tainted ) {
						$f['severity'] = self::HIGH;
						$f['message']  = 'Unserializes data that arrives from the internet or a visitor (a common backdoor)';
					} else {
						$f['severity'] = self::LOW;
					}
				}
			}
			unset( $f );

			// $fn( ... ): the function name itself is data. Normal for callbacks, dangerous when the
			// name can come from a remote server (Essential Plugin: @$clean( $cache, $changelog )).
			// The tell in the Essential Plugin backdoor was @$clean(...): a runtime function name
			// with errors deliberately silenced, next to unserialize() or a remote fetch.
			$risky_call = $gained( 'silent_var_calls' ) && ( $gained_unserialize || $gained_remote );
			if ( $gained( 'var_calls' ) ) {
				$risky      = $risky_call;
				$findings[] = self::finding(
					$risky ? self::HIGH : self::LOW,
					'dynamic-call',
					$rel,
					$risky ? 'Calls a function whose name can come from another server or a visitor' : 'Calls a function chosen at runtime',
					'',
					$new['var_calls']
				);
			}

			// REST endpoint that anyone can call without logging in.
			if ( $gained( 'public_routes' ) ) {
				$risky      = $risky_call || ( $tainted && $gained_unserialize );
				$findings[] = self::finding( $risky ? self::MEDIUM : self::LOW, 'public-route', $rel, 'Adds a REST API endpoint anyone can call without logging in', '', $new['public_routes'] );
			}

			// Reading wp-config.php and opening a separate database connection (Social Warfare 2024).
			if ( ! $is_dev && $gained( 'config_refs' ) ) {
				$findings[] = self::finding( $gained( 'db_direct' ) ? self::HIGH : self::LOW, 'config-read', $rel, 'Reads wp-config.php, which holds your database password', '', $new['config_refs'] );
			}
			if ( $gained( 'db_direct' ) ) {
				$findings[] = self::finding( $gained( 'config_refs' ) ? self::MEDIUM : self::LOW, 'db-direct', $rel, 'Opens its own database connection, bypassing WordPress', '', $new['db_direct'] );
			}
			if ( $gained( 'user_sql' ) ) {
				$findings[] = self::finding( self::HIGH, 'user-sql', $rel, 'Writes user accounts or roles straight into the database', '', $new['user_sql'] );
			}

			// Loader that deletes itself after running (ShapedPlugin 2026).
			if ( $gained( 'self_delete' ) ) {
				$findings[] = self::finding( self::HIGH, 'self-delete', $rel, 'Deletes its own file after running', '', $new['self_delete'] );
			}

			// Installing or activating other plugins, and hiding plugins from the admin list.
			if ( $gained( 'installs' ) ) {
				$findings[] = self::finding( $gained_remote ? self::HIGH : self::MEDIUM, 'installs', $rel, $gained_remote ? 'Downloads and installs other code' : 'Installs or activates other plugins', '', $new['installs'] );
			}
			if ( $gained( 'hides_plugins' ) ) {
				$findings[] = self::finding( $gained_remote ? self::HIGH : self::MEDIUM, 'hides-plugins', $rel, 'Changes which plugins appear in your admin (can hide plugins)', '', $new['hides_plugins'] );
			}
			$strings_new = $new['strings'];
			$strings_old = $old['strings'];
		} else {
			// Ignore block comments (license headers, docblocks) when looking for addresses.
			// Ignore comments (license headers, "see https://bugs.webkit.org/..." notes).
			$strip       = static function ( string $code ): string {
				$stripped = preg_replace( array( '#/\*.*?\*/#s', '#(^|[\s;{}(,])//[^\n]*#' ), array( '', '$1' ), $code );
				// An unclosed comment over about 1 MB makes the regex fail. Keep the comments rather
				// than lose the whole file from the checks below.
				return null === $stripped ? $code : $stripped;
			};
			$strings_new = array( $is_js ? $strip( $new_code ) : $new_code );
			$strings_old = array( $is_js ? $strip( $old_code ) : $old_code );
			// Bundled/minified JS (React, Moment, video players...) is full of library doc links.
			// Hand-written scripts are where a card skimmer would be added.
			$is_bundle = preg_match( '#(\.min\.[cm]?js$|(^|/)(build|dist|vendor|jetpack_vendor)/)#i', $rel ) || preg_match( '/^.{2000,}$/m', substr( $new_code, 0, 200000 ) );
			if ( $is_js && ! $is_bundle ) {
				$js_net         = '/\b(fetch|sendBeacon|XMLHttpRequest|WebSocket)\s*\(|\.src\s*=\s*[\'"`]https?:/';
				$gained_network = preg_match_all( $js_net, $new_code ) > preg_match_all( $js_net, $old_code );
			}
		}

		// Large encoded blobs: decode them and look at what is inside.
		// PHP only: CSS/JS legitimately embed fonts and images as base64.
		if ( $is_php ) {
			$old_blobs = array_flip( self::blobs( $strings_old ) );
			$budget    = self::MAX_UNPACK_BYTES; // Shared by all the blobs in this file.
			$kinds     = array();
			foreach ( self::blobs( $strings_new ) as $blob ) {
				if ( isset( $old_blobs[ $blob ] ) ) {
					continue;
				}
				$verdict = self::classify_blob( $blob, $budget );
				if ( $verdict ) {
					// One finding per kind of blob, however many blobs the file has.
					$key = implode( '|', $verdict );
					if ( ! isset( $kinds[ $key ] ) ) {
						$kinds[ $key ] = array( $verdict, 0, 0 );
					}
					++$kinds[ $key ][1];
					$kinds[ $key ][2] += strlen( $blob );
				}
			}
			foreach ( $kinds as list( $verdict, $count, $chars ) ) {
				$detail     = 1 === $count ? $chars . ' chars' : $count . ' blobs, ' . $chars . ' chars';
				$findings[] = self::finding( $verdict[0], 'blob', $rel, $verdict[1], $detail );
			}
		}

		// New outbound addresses. Only serious when this file also gained a way to send data.
		$hosts_new = self::hosts( $strings_new );
		$hosts_old = self::hosts( $strings_old );
		$script_hosts = self::hosts(
			array_filter(
				$strings_new,
				static function ( $s ) {
					return false !== stripos( $s, '<script' );
				}
			)
		);
		$file_is_suspicious = (bool) array_filter(
			$findings,
			static function ( $f ) {
				return self::HIGH === $f['severity'];
			}
		);

		$script_hosts = array_flip( $script_hosts );
		$per_severity = array(); // Host findings so far, by severity.
		foreach ( array_diff( $hosts_new, $hosts_old ) as $host ) {
			if ( isset( $own_domains[ self::base_domain( $host ) ] ) ) {
				// The plugin's own website. Dropped here, before the summary below, so a summary
				// never counts them (drop_vendor_hosts() can't see inside a summary).
				continue;
			}
			$is_ip = (bool) preg_match( '/^\d{1,3}(\.\d{1,3}){3}$/', $host );
			if ( $gained_network ) {
				// A new integration (Cloudflare, Webflow, a vendor API) is worth a look, not a hold.
				// It is serious with a raw IP or next to another backdoor sign in the same file.
				$severity = $is_php && ( $is_ip || $file_is_suspicious ) ? self::HIGH : self::MEDIUM;
				$why      = 'Adds a connection to a new address: ' . $host;
			} elseif ( $is_php && isset( $script_hosts[ $host ] ) ) {
				$severity = self::MEDIUM;
				$why      = 'Adds a script from a new address to your pages: ' . $host;
			} elseif ( $is_ip ) {
				// Real services use domain names. Hard-coded IPs are typical of attacker servers.
				$severity = self::MEDIUM;
				$why      = 'Mentions a raw IP address: ' . $host;
			} else {
				$severity = self::LOW;
				$why      = 'Mentions a new web address: ' . $host;
			}
			$per_severity[ $severity ] = ( $per_severity[ $severity ] ?? 0 ) + 1;
			if ( $per_severity[ $severity ] <= self::MAX_HOSTS_PER_FILE ) {
				$findings[] = self::finding( $severity, 'new-host', $rel, $why, $host );
			}
		}
		// A file listing thousands of addresses gets one summary per severity, not a finding each.
		foreach ( $per_severity as $severity => $count ) {
			if ( $count > self::MAX_HOSTS_PER_FILE ) {
				$findings[] = self::finding( $severity, 'new-host', $rel, sprintf( 'Mentions %d more new addresses', $count - self::MAX_HOSTS_PER_FILE ) );
			}
		}

		// Calling cards left by sites that distribute pirated ("nulled") premium plugins,
		// which are a common way malware gets onto WordPress sites.
		$nulled = '/\b(babiato|null24|nulled\s+by|wplocker|gpldl|nulljungle|nulledscripts|warez|codelist\.cc|downloadfreethemes)\b/i';
		if ( ( $is_php || $is_js ) && preg_match( $nulled, $new_code, $m ) && ! preg_match( $nulled, $old_code ) ) {
			$findings[] = self::finding( self::HIGH, 'nulled', $rel, 'Contains a marker from a site that distributes pirated plugins ("' . $m[1] . '")' );
		}

		// Tests and build tooling do not run on a live site. Report, but never hold for them.
		if ( $is_dev ) {
			foreach ( $findings as &$f ) {
				if ( ! in_array( $f['rule'], array( 'hidden-php', 'sneaky-ext', 'server-config', 'nulled' ), true ) ) {
					$f['severity'] = self::LOW;
					$f['message'] .= ' (in a test or development file)';
				}
			}
			unset( $f );
		}

		return $findings;
	}

	/** Paths that hold tests, CI config or build tooling rather than code the site runs. */
	public static function is_dev_path( string $rel ): bool {
		$rel = str_replace( '\\', '/', $rel );
		return (bool) preg_match( self::DEV_PATH, $rel ) || (bool) preg_match( self::DEV_FILE_CASE, $rel );
	}

	/**
	 * Compare plugin headers (main file) between versions.
	 *
	 * @return array[] Findings.
	 */
	public static function compare_headers( string $main_file, array $old, array $new ): array {
		$findings = array();

		$old_uri = trim( $old['UpdateURI'] ?? '' );
		$new_uri = trim( $new['UpdateURI'] ?? '' );
		if ( $new_uri !== $old_uri && '' !== $new_uri ) {
			$findings[] = self::finding( self::HIGH, 'update-uri', $main_file, 'Future updates would come from a different server: ' . $new_uri );
		}

		// The author is who controls the code. A new website, homepage or name alone is weaker
		// evidence, but each one is a clue that the plugin may have changed hands.
		$fields = array(
			'Author'    => array( 'author', self::HIGH ),
			'AuthorURI' => array( 'author website', self::MEDIUM ),
			'Name'      => array( 'plugin name', self::MEDIUM ),
			'PluginURI' => array( 'plugin homepage', self::LOW ),
		);
		foreach ( $fields as $key => list( $label, $severity ) ) {
			$a = trim( $old[ $key ] ?? '' );
			$b = trim( $new[ $key ] ?? '' );
			if ( '' !== $a && $a !== $b ) {
				// "John Blackbourn & contributors" -> "John Blackbourn" is a tidy-up, not a new owner.
				if ( 'Author' === $key && self::same_people( $a, $b ) ) {
					$severity = self::LOW;
				}
				$findings[] = self::finding( $severity, 'header-change', $main_file, sprintf( 'The %s changed from "%s" to "%s"', $label, $a, $b ) );
			}
		}

		return $findings;
	}

	/** Do two author strings share a real name (not just "team", "inc", "contributors")? */
	public static function same_people( string $a, string $b ): bool {
		$words = static function ( string $s ): array {
			preg_match_all( '/[\p{L}\p{N}]{3,}/u', strtolower( $s ), $m );
			return array_diff( $m[0], array( 'and', 'the', 'team', 'inc', 'llc', 'ltd', 'gmbh', 'contributors', 'others', 'plugins', 'plugin', 'wordpress', 'dev', 'developers', 'studio', 'labs', 'media', 'software', 'com', 'www' ) );
		};
		return (bool) array_intersect( $words( $a ), $words( $b ) );
	}

	/** example.co.uk -> example.co.uk, ai.yoa.st -> yoa.st, api.example.com -> example.com */
	public static function base_domain( string $host ): string {
		$parts = explode( '.', strtolower( $host ) );
		$n     = count( $parts );
		if ( $n >= 3 && strlen( $parts[ $n - 1 ] ) === 2 && in_array( $parts[ $n - 2 ], array( 'co', 'com', 'org', 'net', 'ac', 'gov', 'edu' ), true ) ) {
			return implode( '.', array_slice( $parts, -3 ) );
		}
		return implode( '.', array_slice( $parts, -2 ) );
	}

	/**
	 * The plugin's own websites: base domains of the installed version's Plugin URI and Author
	 * URI, as keys. Pass them to scan_file().
	 *
	 * @return array<string,bool>
	 */
	public static function vendor_domains( array $old_headers ): array {
		$own = array();
		foreach ( array( 'PluginURI', 'AuthorURI' ) as $key ) {
			$host = (string) wp_parse_url( (string) ( $old_headers[ $key ] ?? '' ), PHP_URL_HOST );
			if ( '' !== $host && ! self::is_allowlisted_host( $host ) ) {
				$own[ self::base_domain( $host ) ] = true;
			}
		}
		return $own;
	}

	/**
	 * Addresses on the plugin's own website (from the installed version's Plugin URI and
	 * Author URI) are not "new": Yoast calling ai.yoa.st is Yoast talking to Yoast.
	 * Only the installed version counts, so an update can't whitelist itself.
	 */
	public static function drop_vendor_hosts( array $findings, array $old_headers ): array {
		$own = self::vendor_domains( $old_headers );
		if ( ! $own ) {
			return $findings;
		}
		return array_values(
			array_filter(
				$findings,
				static function ( $f ) use ( $own ) {
					return ! ( 'new-host' === $f['rule'] && isset( $own[ self::base_domain( $f['detail'] ) ] ) );
				}
			)
		);
	}

	/**
	 * Everything that needs the whole update, not just one file: header and readme changes,
	 * ownership alerts, the plugin's own domains, the takeover pattern and the changelog check.
	 */
	public static function finish( array $findings, string $main, string $old_main_code, string $new_main_code, string $readme, string $old_readme, string $new_readme, array $ownership_findings = array() ): array {
		$old_headers = self::headers( $old_main_code );
		$findings    = array_merge( $findings, self::compare_headers( $main, $old_headers, self::headers( $new_main_code ) ) );
		$findings    = array_merge( $findings, self::compare_readme( $readme, $old_readme, $new_readme ) );
		$findings    = array_merge( $findings, $ownership_findings );
		$findings    = self::drop_vendor_hosts( $findings, $old_headers );
		$findings    = self::correlate( $findings );
		return self::check_changelog( $readme, $old_readme, $new_readme, $findings );
	}

	/**
	 * Compare readme.txt between versions: the contributor list and donate link
	 * often change in the same release when a plugin is sold.
	 *
	 * @return array[] Findings.
	 */
	public static function compare_readme( string $readme_file, string $old, string $new ): array {
		if ( '' === $old || '' === $new ) {
			return array();
		}
		$findings = array();
		$a        = self::readme_meta( $old );
		$b        = self::readme_meta( $new );

		$added   = array_values( array_diff( $b['contributors'], $a['contributors'] ) );
		$removed = array_values( array_diff( $a['contributors'], $b['contributors'] ) );
		if ( $a['contributors'] && ( $added || $removed ) ) {
			$parts = array();
			if ( $added ) {
				$parts[] = 'added ' . implode( ', ', $added );
			}
			if ( $removed ) {
				$parts[] = 'removed ' . implode( ', ', $removed );
			}
			$replaced   = $added && ! array_intersect( $a['contributors'], $b['contributors'] );
			$findings[] = self::finding(
				// Teams add people all the time. A list where nobody from before remains is what a sale looks like.
				$replaced ? self::MEDIUM : self::LOW,
				'contributors',
				$readme_file,
				$replaced ? 'The contributor list was replaced entirely (' . implode( '; ', $parts ) . ')' : 'Contributors changed: ' . implode( '; ', $parts )
			);
		}

		if ( '' !== $a['donate'] && $a['donate'] !== $b['donate'] ) {
			$findings[] = self::finding( self::LOW, 'header-change', $readme_file, sprintf( 'The donate link changed from "%s" to "%s"', $a['donate'], $b['donate'] ) );
		}

		return $findings;
	}

	/**
	 * Words that describe a release with no new behaviour. The Essential Plugin backdoor
	 * shipped as "Check compatibility with WordPress version 6.8.2".
	 */
	const TRIVIAL_CHANGELOG = '/\b(compatib\w*|tested\s+(up\s+)?(to|with)|bump\w*|readme|typos?|translations?|minor|tweaks?|cleanup|clean[\s-]up|stable\s+tag|version\s+number|wordpress\s+\d|wp\s+\d|php\s+\d|maintenance)\b/i';

	/**
	 * Compare what the changelog says with what the code does.
	 *
	 * @return array[] Findings, with a 'changelog' finding added when they disagree.
	 */
	public static function check_changelog( string $readme_file, string $old_readme, string $new_readme, array $findings ): array {
		$added = self::new_changelog_lines( $old_readme, $new_readme );
		if ( ! $added ) {
			return $findings; // No changelog in readme.txt, or not updated: nothing to compare.
		}
		foreach ( $added as $line ) {
			if ( ! preg_match( self::TRIVIAL_CHANGELOG, $line ) ) {
				return $findings; // The release describes real changes.
			}
		}

		$code = array_filter(
			$findings,
			static function ( $f ) {
				return in_array( $f['rule'], self::CAPABILITY_RULES, true ) && self::LOW !== $f['severity'];
			}
		);
		if ( ! $code ) {
			return $findings;
		}

		$what = array_values( array_unique( array_map( array( __CLASS__, 'capability_label' ), $code ) ) );
		array_unshift(
			$findings,
			self::finding(
				self::HIGH,
				'changelog',
				$readme_file,
				'The changelog only says "' . self::shorten( implode( ' / ', $added ), 90 ) . '", but this update ' . self::join_list( $what ) . '. The 2025 Essential Plugin backdoor was hidden the same way.'
			)
		);
		return $findings;
	}

	/** Changelog lines in the new readme that were not in the old one. */
	public static function new_changelog_lines( string $old_readme, string $new_readme ): array {
		$section = static function ( string $readme ): array {
			// Two plain searches for the start and end of the section. One pattern matching the whole
			// section fails on PCRE's backtracking limit for a long changelog, which would switch
			// this check off for anyone who pads their readme.
			if ( ! preg_match( '/^==\s*Changelog\s*==[ \t]*$/mi', $readme, $m, PREG_OFFSET_CAPTURE ) ) {
				return array();
			}
			$start = $m[0][1] + strlen( $m[0][0] );
			$end   = preg_match( '/^==[^=]/m', $readme, $m, PREG_OFFSET_CAPTURE, $start ) ? $m[0][1] : strlen( $readme );
			$lines = array();
			foreach ( preg_split( '/\R/', substr( $readme, $start, $end - $start ) ) as $line ) {
				$line = trim( preg_replace( array( '/^[\s*\-+#]+/', '/^\[[^\]]{0,12}\]\s*/' ), '', $line ) );
				// Skip blank lines and version headings like "= 2.6.7 (08, Aug 2025) =".
				if ( '' !== $line && ! preg_match( '/^=.*=$/', $line ) && ! preg_match( '/^[\d.]+(\s*\(.*\))?$/', $line ) ) {
					$lines[] = $line;
				}
			}
			return $lines;
		};
		$old = $section( $old_readme );
		$new = $section( $new_readme );
		if ( ! $new ) {
			return array();
		}
		return array_values( array_diff( $new, $old ) );
	}

	private static function shorten( string $text, int $max ): string {
		return strlen( $text ) > $max ? substr( $text, 0, $max - 1 ) . '…' : $text;
	}

	/** Contributors (lowercase, sorted) and donate link from a readme.txt header. */
	public static function readme_meta( string $readme ): array {
		$head         = substr( $readme, 0, 4096 );
		$contributors = array();
		if ( preg_match( '/^\s*Contributors:\s*(.+)$/mi', $head, $m ) ) {
			$contributors = array_values( array_unique( array_filter( array_map( 'strtolower', array_map( 'trim', explode( ',', $m[1] ) ) ) ) ) );
			sort( $contributors );
		}
		return array(
			'contributors' => $contributors,
			'donate'       => preg_match( '/^\s*Donate link:\s*(\S+)/mi', $head, $m ) ? $m[1] : '',
		);
	}

	/** Findings that suggest the plugin changed hands. */
	const OWNERSHIP_RULES = array( 'ownership', 'contributors', 'header-change' );

	/** Findings that mean the update adds a way to reach out, run or install code. */
	const CAPABILITY_RULES = array( 'network', 'new-host', 'unserialize', 'dynamic-call', 'dynamic-code', 'shell', 'installs', 'users', 'user-sql', 'login', 'blob', 'public-route', 'self-delete', 'db-direct', 'update-uri' );

	/**
	 * The buy-and-backdoor pattern: a change of hands AND new code that phones home or
	 * runs remote instructions in the same update. Adds one top finding explaining that.
	 */
	public static function correlate( array $findings ): array {
		$owner = array();
		$code  = array();
		foreach ( $findings as $f ) {
			if ( in_array( $f['rule'], self::OWNERSHIP_RULES, true ) ) {
				$owner[] = $f;
			}
			if ( in_array( $f['rule'], self::CAPABILITY_RULES, true ) && self::LOW !== $f['severity'] ) {
				$code[] = $f;
			}
		}
		// Real signs of a new owner: WordPress.org says so, the author is someone else entirely,
		// or nobody from the old contributor list remains. A new website alone is not enough.
		$strong_owner = array_filter(
			$owner,
			static function ( $f ) {
				return 'ownership' === $f['rule']
					|| ( 'header-change' === $f['rule'] && self::HIGH === $f['severity'] )
					|| ( 'contributors' === $f['rule'] && self::LOW !== $f['severity'] );
			}
		);
		if ( ! $strong_owner || ! $code ) {
			return $findings;
		}

		$what = array_values( array_unique( array_map( array( __CLASS__, 'capability_label' ), $code ) ) );

		// Contributors added while the original ones stay usually means a developer moved the
		// plugin to a company account (Contact Form 7 in 2025), not a sale.
		$kept_original = (bool) array_filter(
			$findings,
			static function ( $f ) {
				return 'contributors' === $f['rule'] && false !== strpos( $f['message'], 'added' ) && false === strpos( $f['message'], 'removed' );
			}
		);

		$message = 'This plugin appears to have changed hands, and this update ' . self::join_list( $what ) . '. '
			. ( $kept_original
				? 'The original developer is still listed as a contributor, which usually means a move to a company account rather than a sale. '
				: '' )
			. 'Most ownership changes are legitimate, but buying a trusted plugin and then shipping a backdoor is exactly how the 2025 Essential Plugin attack worked. Check who the new owner is before updating.';

		array_unshift(
			$findings,
			self::finding( self::HIGH, 'owner-and-code', '', $message, count( $strong_owner ) . ' ownership + ' . count( $code ) . ' code signals' )
		);
		return $findings;
	}

	private static function capability_label( array $f ): string {
		switch ( $f['rule'] ) {
			case 'network':
			case 'new-host':
				return 'adds code that contacts another server';
			case 'installs':
				return 'downloads or installs other code';
			case 'users':
			case 'user-sql':
			case 'login':
				return 'touches user accounts';
			case 'update-uri':
				return 'moves future updates to another server';
			default:
				return 'adds code that can run instructions it receives';
		}
	}

	private static function join_list( array $items ): string {
		if ( count( $items ) < 2 ) {
			return (string) reset( $items );
		}
		$last = array_pop( $items );
		return implode( ', ', $items ) . ' and ' . $last;
	}

	/** Parse the standard plugin header block (same fields WordPress reads). */
	public static function headers( string $code ): array {
		$fields = array(
			'Name'      => 'Plugin Name',
			'Version'   => 'Version',
			'Author'    => 'Author',
			'AuthorURI' => 'Author URI',
			'PluginURI' => 'Plugin URI',
			'UpdateURI' => 'Update URI',
		);
		$head = str_replace( "\r", "\n", substr( $code, 0, 8192 ) ); // Like get_file_data(): CR-only line endings.
		$out  = array();
		foreach ( $fields as $key => $label ) {
			$out[ $key ] = preg_match( '/^(?:[ \t]*<\?php)?[ \t\/*#@]*' . preg_quote( $label, '/' ) . ':(.*)$/mi', $head, $m )
				? trim( preg_replace( '/\s*(?:\*\/|\?>).*/', '', $m[1] ) )
				: '';
		}
		return $out;
	}

	/**
	 * Add one file's findings to a review, keeping at most MAX_PER_KIND per rule and severity.
	 * Findings over that are counted in one summary finding with the same rule and severity, so
	 * every kind of finding the hold decision looks at is still there, but a crafted package
	 * can't produce enough findings to use up memory.
	 *
	 * @param array[] $findings The review's findings. New ones are appended.
	 * @param array   $kinds    Bookkeeping for this review: start with an empty array.
	 * @param array[] $more     Findings to add.
	 */
	public static function collect( array &$findings, array &$kinds, array $more ): void {
		foreach ( $more as $f ) {
			$key = $f['rule'] . '|' . $f['severity'];
			if ( ! isset( $kinds[ $key ] ) ) {
				$kinds[ $key ] = array( 0, null ); // Findings seen, index of the summary finding.
			}
			$seen = ++$kinds[ $key ][0];
			if ( $seen <= self::MAX_PER_KIND ) {
				$findings[] = $f;
				continue;
			}
			if ( null === $kinds[ $key ][1] ) {
				$findings[]       = self::finding( $f['severity'], $f['rule'], '', '' );
				$kinds[ $key ][1] = array_key_last( $findings );
				$kinds[ $key ][2] = $f['message'];
			}
			$findings[ $kinds[ $key ][1] ]['message'] = sprintf( '%1$d more findings like "%2$s" (not listed)', $seen - self::MAX_PER_KIND, $kinds[ $key ][2] );
		}
	}

	/** Highest severity in a list of findings, or '' if there are none. */
	public static function max_severity( array $findings ): string {
		$rank = array( self::LOW => 1, self::MEDIUM => 2, self::HIGH => 3 );
		$max  = '';
		foreach ( $findings as $f ) {
			if ( '' === $max || $rank[ $f['severity'] ] > $rank[ $max ] ) {
				$max = $f['severity'];
			}
		}
		return $max;
	}

	/* ------------------------------------------------------------------ */

	/**
	 * Findings for an added or changed file too big to read at once (over Differ::MAX_SCAN_BYTES),
	 * so padding a file can't be used to hide code. A PHP or server config file nobody checked is
	 * treated as risky. Images, fonts and other files that never contain PHP are read a piece at
	 * a time for hidden PHP. Large JavaScript bundles and other assets are common and not reported.
	 *
	 * @param string    $rel   Path inside the plugin.
	 * @param int       $bytes File size.
	 * @param Tree|null $new   The update, to read files that never contain PHP.
	 * @param Tree|null $old   The installed version (null for files the update adds).
	 * @return array[] Findings.
	 */
	public static function too_large( string $rel, int $bytes, ?Tree $new = null, ?Tree $old = null ): array {
		$ext = strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) );
		if ( in_array( strtolower( basename( $rel ) ), self::SERVER_CONFIG, true ) ) {
			// Like 'server-config' in scan_file(): it matters in any folder, tests included.
			return array( self::finding( self::HIGH, 'unchecked', $rel, 'This server settings file is too large for Patchova to check', self::megabytes( $bytes ) ) );
		}
		if ( $new && in_array( $ext, self::NEVER_PHP_EXT, true ) ) {
			if ( self::stream_has_php( $new->stream( $rel ) ) && ! ( $old && self::stream_has_php( $old->stream( $rel ) ) ) ) {
				return array( self::finding( self::HIGH, 'hidden-php', $rel, 'A .' . $ext . ' file contains PHP code' ) );
			}
			return array();
		}
		if ( 'php' !== $ext && ! in_array( $ext, self::SNEAKY_PHP_EXT, true ) ) {
			return array();
		}
		$finding = self::finding( self::HIGH, 'unchecked', $rel, 'This PHP file is too large for Patchova to check', self::megabytes( $bytes ) );
		if ( self::is_dev_path( $rel ) ) {
			// Same as scan_file(): tests and build tooling don't run on a live site.
			$finding['severity'] = self::LOW;
			$finding['message'] .= ' (in a test or development file)';
		}
		return array( $finding );
	}

	/** A finding for a problem with the update package itself (see Zip_Tree::problems()). */
	public static function package_problem( string $message ): array {
		return self::finding( self::HIGH, 'package', '', $message );
	}

	/** Does this text contain PHP code (HIDDEN_PHP)? A failed match counts as yes. */
	private static function has_php( string $data ): bool {
		return '' !== $data && 0 !== preg_match( self::HIDDEN_PHP, $data );
	}

	/**
	 * has_php() for a file read from a stream 1 MB at a time. Each piece is checked together with
	 * the end of the one before, so code split across two pieces is still found.
	 *
	 * @param resource|null $stream Closed here.
	 */
	public static function stream_has_php( $stream ): bool {
		if ( ! $stream ) {
			return false;
		}
		$found = false;
		$tail  = '';
		while ( ! $found ) {
			$piece = stream_get_contents( $stream, 1048576 );
			if ( false === $piece || '' === $piece ) {
				break;
			}
			$window = $tail . $piece;
			$found  = self::has_php( $window );
			$tail   = substr( $window, -512 );
		}
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream opened by Tree::stream().
		return $found;
	}

	/**
	 * Is there enough memory to split this code into tokens? token_get_all() needs about
	 * 240 bytes per token (420 before PHP 8.2), and crafted code can have a token for every
	 * byte: 1 MB of it can need 240 MB.
	 *
	 * @param string $code PHP source.
	 */
	private static function fits_in_memory( string $code ): bool {
		$limit = self::memory_limit();
		if ( $limit <= 0 ) {
			return true; // No memory limit.
		}
		$extra = 4 * strlen( $code ); // The source, copies of its text, and the checks after tokenizing.
		// A quick upper bound first: PHP never splits code into more tokens than it has UNITS.
		$units = preg_match_all( self::UNITS, $code );
		if ( false === $units ) {
			return false;
		}
		if ( self::has_memory( $units * self::token_bytes( true, true ) + $extra, $limit ) ) {
			return true;
		}
		// That bound counts every word in every comment and string, several times what real code
		// needs. Count the real tokens instead.
		$need = self::token_memory( $code, $limit );
		return $need >= 0 && self::has_memory( $need + $extra, $limit );
	}

	/**
	 * Memory token_get_all() would need for this code, worked out from its real tokens. The code
	 * is tokenized about TOKENIZE_CHUNK bytes at a time, so this needs little memory itself. Each
	 * piece starts where the one before left PHP in plain code (outside any string, heredoc or
	 * HTML), and from there PHP splits the rest exactly as it would if it read the whole file.
	 * When no such point turns up, the rest is counted with the quick upper bound instead.
	 *
	 * @param string $code  PHP source.
	 * @param int    $limit PHP's memory limit in bytes.
	 * @param int    $chunk Bytes per piece (smaller in tests).
	 * @return int Bytes, or -1 when they are more than PHP has left (or than one piece needs).
	 */
	private static function token_memory( string $code, int $limit, int $chunk = self::TOKENIZE_CHUNK ): int {
		if ( ! self::has_memory( $chunk * self::token_bytes( true, true ), $limit ) ) {
			return -1;
		}
		gc_mem_caches();
		$room   = 0.9 * $limit - memory_get_usage( true ); // Past this, the answer is already no.
		$length = strlen( $code );
		$total  = 0;
		$pos    = 0;
		$size   = $chunk;
		$prefix = ''; // A file starts as HTML until "<?php"; later pieces start inside PHP code.
		while ( $pos < $length ) {
			// End the piece after a line break, so no token that fits on one line is cut short.
			// Without one (a long data line or minified code), run to the next line break.
			$piece = substr( $code, $pos, $size );
			$cut   = strrpos( $piece, "\n" );
			if ( $pos + strlen( $piece ) < $length && ( false === $cut || 0 === $cut ) ) {
				$end   = strpos( $code, "\n", $pos + strlen( $piece ) );
				$piece = false === $end ? substr( $code, $pos ) : substr( $code, $pos, $end + 1 - $pos );
			} elseif ( $pos + strlen( $piece ) < $length ) {
				$piece = substr( $piece, 0, $cut + 1 );
			}
			if ( strlen( $piece ) > $chunk ) {
				// Bigger than a usual piece: tokenize it only if the quick bound says it fits.
				$units = preg_match_all( self::UNITS, $piece );
				if ( false === $units || ! self::has_memory( $units * self::token_bytes( true, true ), $limit ) ) {
					break;
				}
			}
			$last    = $pos + strlen( $piece ) >= $length;
			$counted = self::count_piece( $prefix, $piece, $last );
			if ( null === $counted ) {
				if ( $last ) {
					break;
				}
				// No point in plain code (inside a long comment or string, say): try a bigger piece.
				$size = 2 * max( $size, strlen( $piece ) );
				continue;
			}
			$total += $counted[1];
			$pos   += $counted[0];
			$size   = $chunk;
			$prefix = '<?php ';
			if ( $total > $room ) {
				return -1; // Already more than there is: no need to count the rest.
			}
		}
		if ( $pos < $length ) {
			// Two tokens more than the bound, for one cut short where the rest starts.
			$rest = preg_match_all( self::UNITS, substr( $code, $pos ) );
			if ( false === $rest ) {
				return -1;
			}
			$total += ( $rest + 2 ) * self::token_bytes( true, true );
		}
		return $total;
	}

	/**
	 * Tokenize one piece of code (see token_memory()) and follow the state PHP's tokenizer is in
	 * after each token: HTML, plain code, a string or heredoc (and "$var[...]" inside one), or
	 * just after "->", where PHP reads a property name. PHP keeps a stack of the states to go
	 * back to at each "}", because "{$" inside a string starts code that a "}" ends.
	 *
	 * @param string $prefix '' at the start of the file, or "<?php " to start inside PHP code.
	 * @param string $piece  The code.
	 * @param bool   $last   Whether the piece runs to the end of the file.
	 * @return array{0:int,1:int}|null [bytes of the piece before the last point where PHP is in
	 *         plain code, memory the tokens before it need]. For the last piece, the whole piece.
	 *         Null when there is no such point, or the tokens are not what this expects.
	 */
	private static function count_piece( string $prefix, string $piece, bool $last ): ?array {
		$tokens = @token_get_all( $prefix . $piece ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- PHP 7.4 warns once per stray control character.
		$first  = $tokens[0] ?? null;
		if ( '' !== $prefix && ( ! is_array( $first ) || T_OPEN_TAG !== $first[0] || $prefix !== $first[1] ) ) {
			return null;
		}
		$nullsafe = defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) ? T_NULLSAFE_OBJECT_OPERATOR : -1;
		$mode     = '' === $prefix ? 'html' : 'code';
		$closer   = null;    // What ends the current string: '"', '`' or T_END_HEREDOC.
		$stack    = array(); // What PHP goes back to at each "}": 'code', or a string's closer.
		$strings  = 0;       // Strings waiting in $stack.
		$offset   = 0;       // Bytes of $piece before the current token.
		$bytes    = 0;       // Memory the tokens before the current one need.
		$split    = null;
		$count    = count( $tokens );
		for ( $k = '' === $prefix ? 0 : 1; $k < $count; $k++ ) {
			$t = $tokens[ $k ];
			// One-character tokens are plain strings. b"..." gives '"' with the text 'b"'.
			$id   = is_array( $t ) ? $t[0] : substr( $t, -1 );
			$size = strlen( is_array( $t ) ? $t[1] : $t );
			if ( 'code' === $mode && 0 === $strings && $offset > 0 ) {
				$split = array( $offset, $bytes );
			}
			if ( 'prop' === $mode && ( T_WHITESPACE === $id || T_OBJECT_OPERATOR === $id || $nullsafe === $id ) ) {
				$mode = 'prop'; // After "->" PHP reads a property name, skipping spaces.
			} elseif ( 'prop' === $mode && T_STRING === $id ) {
				$mode = 'code';
			} else {
				// After "->", anything but a name is read as plain code.
				$mode = self::next_mode( 'prop' === $mode ? 'code' : $mode, $id, $closer, $stack, $strings );
			}
			if ( '' === $mode ) {
				return null;
			}
			$bytes  += self::token_bytes( is_array( $t ), $size > 1 );
			$offset += $size;
		}
		if ( strlen( $piece ) !== $offset ) {
			return null; // The tokens don't add up to the piece.
		}
		return $last ? array( $offset, $bytes ) : $split;
	}

	/**
	 * The tokenizer's state after one token (see count_piece()), or '' when the token is not one
	 * this follows: the rest of the file is then counted with the quick upper bound.
	 *
	 * @param string     $mode    'html', 'code', 'str' (string or heredoc) or 'offset' ("$var[" in one).
	 * @param int|string $id      Token id, or the character of a one-character token.
	 * @param mixed      $closer  What ends the current string. Updated here.
	 * @param array      $stack   States to go back to at "}". Updated here.
	 * @param int        $strings Strings waiting in $stack. Updated here.
	 */
	private static function next_mode( string $mode, $id, &$closer, array &$stack, int &$strings ): string {
		$nullsafe = defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) ? T_NULLSAFE_OBJECT_OPERATOR : -1;
		switch ( $mode ) {
			case 'html':
				if ( T_OPEN_TAG === $id || T_OPEN_TAG_WITH_ECHO === $id ) {
					return 'code';
				}
				return T_INLINE_HTML === $id ? 'html' : '';
			case 'code':
				if ( '{' === $id ) {
					$stack[] = 'code';
				} elseif ( '}' === $id && $stack ) {
					$back = array_pop( $stack );
					if ( 'code' !== $back ) {
						--$strings;
						$closer = $back;
						return 'str'; // The end of "{$...}" inside a string.
					}
				} elseif ( '"' === $id || '`' === $id ) {
					$closer = $id;
					return 'str';
				} elseif ( T_START_HEREDOC === $id ) {
					$closer = T_END_HEREDOC;
					return 'str';
				} elseif ( T_OBJECT_OPERATOR === $id || $nullsafe === $id ) {
					return 'prop';
				} elseif ( T_CLOSE_TAG === $id ) {
					return 'html';
				} elseif ( T_HALT_COMPILER === $id ) {
					return ''; // The rest of the file is one token.
				}
				return 'code';
			case 'offset':
				// "$var[...]" in a string ends at "]", or at the empty token PHP gives for an offset it rejects.
				return ']' === $id || T_ENCAPSED_AND_WHITESPACE === $id ? 'str' : 'offset';
			default: // 'str'
				if ( $closer === $id ) {
					$closer = null;
					return 'code';
				}
				if ( '[' === $id ) {
					return 'offset';
				}
				if ( T_CURLY_OPEN === $id || T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
					$stack[] = $closer;
					++$strings;
					return 'code';
				}
				return 'str';
		}
	}

	/**
	 * Memory token_get_all() uses for one token, measured on PHP 7.4, 8.1 and 8.3: a slot in the
	 * list (counted three times, as PHP doubles the list while it grows), and for any token but a
	 * single character, a small array [id, text, line] and, for text longer than one character, a
	 * copy of the text (its length is covered separately, see fits_in_memory()).
	 *
	 * @param bool $is_array  Whether the token is an array.
	 * @param bool $long_text Whether its text is longer than one character.
	 */
	private static function token_bytes( bool $is_array, bool $long_text ): int {
		$new = PHP_VERSION_ID >= 80200; // PHP 8.2 halved the size of list slots.
		return 3 * ( $new ? 16 : 32 ) + ( $is_array ? ( $new ? 216 : 376 ) + ( $long_text ? 32 : 0 ) : 0 );
	}

	/**
	 * Would $bytes more stay under 90% of PHP's memory limit?
	 *
	 * @param int $bytes Memory needed.
	 * @param int $limit PHP's memory limit in bytes.
	 */
	private static function has_memory( int $bytes, int $limit ): bool {
		if ( memory_get_usage( true ) + $bytes < 0.9 * $limit ) {
			return true;
		}
		// PHP keeps freed memory for reuse, which counts as used (60 MB after a 1 MB file, say).
		// Hand it back and look again.
		gc_mem_caches();
		return memory_get_usage( true ) + $bytes < 0.9 * $limit;
	}

	/** PHP's memory_limit in bytes, or -1 when there is none. */
	private static function memory_limit(): int {
		$value = trim( (string) ini_get( 'memory_limit' ) );
		$units = array(
			'k' => 1024,
			'm' => 1048576,
			'g' => 1073741824,
		);
		return (int) $value * ( $units[ strtolower( substr( $value, -1 ) ) ] ?? 1 );
	}

	/** A size for messages, e.g. "2.4 MB". */
	private static function megabytes( int $bytes ): string {
		return round( $bytes / 1048576, 1 ) . ' MB';
	}

	/** One finding, with at most 10 line numbers. */
	private static function finding( string $severity, string $rule, string $file, string $message, string $detail = '', array $lines = array() ): array {
		return array(
			'severity' => $severity,
			'rule'     => $rule,
			'file'     => $file,
			'message'  => $message,
			'detail'   => $detail,
			'lines'    => array_slice( array_values( array_unique( $lines ) ), 0, 10 ),
		);
	}

	/**
	 * Walk PHP tokens once and collect risky calls, eval, backticks and string literals.
	 */
	private static function analyse_php( string $code ): array {
		$out = array(
			'calls'      => array(),
			'eval'       => 0,
			'eval_lines' => array(),
			'backticks'    => 0,
			'strings'      => array(),
			'dev_includes' => array(),
			'input'        => array(), // Lines reading $_GET, $_POST, $_REQUEST or $_COOKIE.
			// Each of the following is a list of line numbers.
			'fetch'         => array(), // file_get_contents(), fopen()... (local or remote)
			'var_calls'     => array(), // $fn( ... )
			'silent_var_calls' => array(), // @$fn( ... )
			'public_routes' => array(), // register_rest_route() with __return_true
			'config_refs'   => array(), // 'wp-config.php'
			'db_direct'     => array(), // new mysqli, mysqli_connect, new PDO
			'user_sql'      => array(), // raw SQL writing to users / usermeta
			'self_delete'   => array(), // unlink( __FILE__ )
			'installs'      => array(), // activate_plugin, unzip_file, new Plugin_Upgrader
			'hides_plugins' => array(), // add_filter( 'all_plugins', ... )
			'admin_literal' => array(), // 'administrator' as a string
			'fixed_login'   => array(), // wp_set_auth_cookie( 1 ) — log in as a hard-coded user
			'unchecked'     => '',      // Why the code could not be checked, if it could not.
		);
		if ( '' === $code ) {
			return $out;
		}

		// PHP's tokenizer reads ahead through each heredoc to find its end, and again for every
		// heredoc nested inside another, so deeply nested ones keep it busy for minutes.
		if ( substr_count( $code, '<<<' ) * strlen( $code ) > self::MAX_HEREDOC_SCAN ) {
			$out['unchecked'] = 'This PHP file is too complex for Patchova to check';
			return $out;
		}

		if ( ! self::fits_in_memory( $code ) ) {
			$out['unchecked'] = 'This PHP file is too large for Patchova to check';
			return $out;
		}

		try {
			$tokens = @token_get_all( $code ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- PHP 7.4 logs a warning for every stray control character.
		} catch ( \Throwable $e ) {
			$out['unchecked'] = 'Patchova could not read this PHP file';
			return $out;
		}

		// Looking ahead for a call's arguments or an include's path is cheap in real code, but
		// unclosed brackets can make every lookahead run to the end of the file. Cap the total.
		$lookahead = self::LOOKAHEAD_PER_TOKEN * count( $tokens ) + 10000;

		$skip_prev = array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST );
		if ( defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) ) {
			$skip_prev[] = T_NULLSAFE_OBJECT_OPERATOR;
		}
		$name_tokens = array( T_STRING );
		if ( defined( 'T_NAME_FULLY_QUALIFIED' ) ) {
			$name_tokens[] = T_NAME_FULLY_QUALIFIED;
		}

		$n    = count( $tokens );
		$prev = null; // Previous significant token.
		for ( $i = 0; $i < $n; $i++ ) {
			if ( $lookahead < 0 ) {
				$out['unchecked'] = 'This PHP file is too complex for Patchova to check';
				return $out;
			}
			$t = $tokens[ $i ];

			if ( is_array( $t ) ) {
				list( $id, $text, $line ) = $t;

				if ( in_array( $id, array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
					continue;
				}

				$prev_id = is_array( $prev ) ? $prev[0] : $prev;

				// $fn( ... ) — a call where the function name is a variable.
				if ( T_VARIABLE === $id && '$this' !== $text && ! in_array( $prev_id, array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW, '->' ), true ) && '(' === self::next_significant( $tokens, $i ) ) {
					$out['var_calls'][] = $line;
					if ( '@' === $prev_id ) {
						$out['silent_var_calls'][] = $line; // Errors deliberately hidden.
					}
				}

				// new mysqli / new PDO / new Plugin_Upgrader.
				if ( T_NEW === $id ) {
					$class = (string) self::next_significant( $tokens, $i );
					if ( '\\' === $class ) {
						// Before PHP 8, the backslash in "new \mysqli" is a token of its own.
						$class = (string) self::next_significant( $tokens, self::next_index( $tokens, $i ) );
					}
					$class = strtolower( ltrim( $class, '\\' ) );
					if ( in_array( $class, array( 'mysqli', 'pdo' ), true ) ) {
						$out['db_direct'][] = $line;
					} elseif ( in_array( $class, array( 'plugin_upgrader', 'wp_upgrader' ), true ) ) {
						$out['installs'][] = $line;
					}
				}

				if ( T_EVAL === $id ) {
					$out['eval']++;
					$out['eval_lines'][] = $line;
				} elseif ( in_array( $id, array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) ) {
					// Collect the path strings of this include statement.
					// Only the path expression: stop at ; or at a , or ) that closes it
					// (e.g. array_replace_recursive( require __DIR__ . '/en.php', [ ... ] )).
					$depth = 0;
					for ( $j = $i + 1; $j < $n && $lookahead-- > 0; $j++ ) {
						$tk = $tokens[ $j ];
						if ( ';' === $tk || ( 0 === $depth && ( ',' === $tk || ')' === $tk || ']' === $tk ) ) ) {
							break;
						}
						if ( '(' === $tk || '[' === $tk ) {
							$depth++;
						} elseif ( ')' === $tk || ']' === $tk ) {
							$depth--;
						}
						if ( is_array( $tk ) && T_CONSTANT_ENCAPSED_STRING === $tk[0] && self::is_dev_path( trim( $tk[1], '\'"' ) ) ) {
							$out['dev_includes'][] = $line;
							break;
						}
					}
				} elseif ( T_VARIABLE === $id && in_array( $text, array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ), true ) ) {
					$out['input'][] = $line;
				} elseif ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
					$out['strings'][] = $text;
					if ( preg_match( '/^[\'"]administrator[\'"]$/i', $text ) ) {
						$out['admin_literal'][] = $line;
					}
					if ( false !== stripos( $text, 'wp-config.php' ) ) {
						$out['config_refs'][] = $line;
					}
				} elseif ( in_array( $id, $name_tokens, true ) ) {
					$name    = strtolower( ltrim( $text, '\\' ) );
					$is_call = ! in_array( is_array( $prev ) ? $prev[0] : null, $skip_prev, true ) && '(' === self::next_significant( $tokens, $i );
					if ( ! $is_call ) {
						$prev = $t;
						continue;
					}
					if ( isset( self::CALL_RULES[ $name ] ) ) {
						$out['calls'][ $name ][] = $line;
					}
					switch ( $name ) {
						case 'file_get_contents':
						case 'fopen':
						case 'file':
						case 'readfile':
						case 'copy':
						case 'get_headers':
						case 'simplexml_load_file':
							$args = self::call_args( $tokens, $i, $lookahead );
							if ( preg_match( '#(https?|ftp)://#i', $args ) || preg_match( '/(\$|->)\w*(url|uri|endpoint|api|remote|server|host|src|feed)\w*/i', $args ) ) {
								$out['fetch'][] = $line;
							}
							break;
						case 'register_rest_route':
							if ( false !== strpos( self::call_args( $tokens, $i, $lookahead ), '__return_true' ) ) {
								$out['public_routes'][] = $line;
							}
							break;
						case 'unlink':
							if ( preg_match( '/^\s*__FILE__\s*$/', self::call_args( $tokens, $i, $lookahead ) ) ) {
								$out['self_delete'][] = $line;
							}
							break;
						case 'mysqli_connect':
						case 'mysql_connect':
						case 'pg_connect':
							$out['db_direct'][] = $line;
							break;
						case 'activate_plugin':
						case 'activate_plugins':
						case 'unzip_file':
							$out['installs'][] = $line;
							break;
						case 'wp_set_auth_cookie':
							if ( preg_match( '/^\s*\d+\s*(,|$)/', self::call_args( $tokens, $i, $lookahead ) ) ) {
								$out['fixed_login'][] = $line;
							}
							break;
						case 'add_filter':
							if ( preg_match( '/^\s*[\'"](all_plugins|show_advanced_plugins)[\'"]/', self::call_args( $tokens, $i, $lookahead ) ) ) {
								$out['hides_plugins'][] = $line;
							}
							break;
					}
				}
			} elseif ( '`' === $t ) {
				$out['backticks']++;
			}

			$prev = $t;
		}
		if ( $lookahead < 0 ) {
			$out['unchecked'] = 'This PHP file is too complex for Patchova to check';
			return $out;
		}

		$out['backticks'] = intdiv( $out['backticks'], 2 );

		// Raw SQL writing to the users tables. Interpolated strings like
		// "INSERT INTO {$prefix}users" are split into several tokens, so match on the
		// source with interpolations removed (newlines kept, so line numbers stay right).
		// Every repeat is bounded: an unclosed "{$" or "$a[" before a long line made the old
		// patterns quadratic, and a match that fails on PCRE's limits must not hide the rest.
		$flat = preg_replace( '/\{\$[^}\n]{0,200}+\}|\$\w+(?:\[[^\]\n]{0,200}+\])?/', '', $code );
		if ( null === $flat ) {
			$out['unchecked'] = 'This PHP file is too complex for Patchova to check';
			return $out;
		}
		$line   = 1;
		$offset = 0; // Newlines are counted up to here.
		while ( preg_match( '/\b(?:INSERT\s++INTO|UPDATE|REPLACE\s++INTO)\s++[`\'"]?+[\w.]{0,64}?(?:users|usermeta)\b/i', $flat, $hit, PREG_OFFSET_CAPTURE, $offset ) ) {
			// Count only the newlines since the last match, not from the top of the file each time.
			$line             += substr_count( $flat, "\n", $offset, $hit[0][1] - $offset );
			$out['user_sql'][] = $line;
			$offset            = $hit[0][1] + strlen( $hit[0][0] );
			$line             += substr_count( $hit[0][0], "\n" );
		}
		if ( PREG_NO_ERROR !== preg_last_error() ) {
			$out['unchecked'] = 'This PHP file is too complex for Patchova to check';
		}

		return $out;
	}

	/**
	 * Source text of the arguments of the call whose name is at $tokens[$i] (comments stripped).
	 *
	 * @param array $tokens From token_get_all().
	 * @param int   $i      Index of the function name.
	 * @param int   $budget Tokens that may still be looked at. Reduced by each token read here.
	 */
	private static function call_args( array $tokens, int $i, int &$budget ): string {
		$n     = count( $tokens );
		$depth = 0;
		$out   = '';
		for ( $j = $i + 1; $j < $n && $budget-- > 0; $j++ ) {
			$t    = $tokens[ $j ];
			$text = is_array( $t ) ? $t[1] : $t;
			if ( is_array( $t ) && in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			if ( '(' === $text ) {
				if ( 0 === $depth++ ) {
					continue;
				}
			} elseif ( ')' === $text && 0 === --$depth ) {
				break;
			}
			if ( $depth > 0 ) {
				$out .= $text;
			}
		}
		return $out;
	}

	/** Index of the next token that isn't whitespace or a comment, or count( $tokens ). */
	private static function next_index( array $tokens, int $i ): int {
		$n = count( $tokens );
		for ( $j = $i + 1; $j < $n; $j++ ) {
			if ( ! is_array( $tokens[ $j ] ) || ! in_array( $tokens[ $j ][0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				return $j;
			}
		}
		return $n;
	}

	private static function next_significant( array $tokens, int $i ) {
		$n = count( $tokens );
		for ( $j = $i + 1; $j < $n; $j++ ) {
			$t = $tokens[ $j ];
			if ( is_array( $t ) && in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			return is_array( $t ) ? $t[1] : $t;
		}
		return null;
	}

	/** Distinct hostnames referenced in a list of strings. */
	private static function hosts( array $strings ): array {
		$hosts = array();
		foreach ( $strings as $s ) {
			// Host names are at most 253 characters. Without that bound, one long run of "a.a.a..."
			// after "http://" makes the match fail on PCRE's backtracking limit (when PCRE's JIT is
			// off), which loses every other address in the same text.
			if ( preg_match_all( '#\b(?:https?|wss?)://(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][a-z0-9.-]{0,251}\.[a-z]{2,24})\b#i', $s, $m ) ) {
				foreach ( $m[1] as $h ) {
					$h = strtolower( $h );
					if ( ! self::is_allowlisted_host( $h ) && ! preg_match( '/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.)/', $h ) ) {
						$hosts[ $h ] = true;
					}
				}
			}
		}
		return array_keys( $hosts );
	}

	private static function is_allowlisted_host( string $host ): bool {
		foreach ( self::HOST_ALLOWLIST as $allowed ) {
			if ( $host === $allowed || substr( $host, -strlen( $allowed ) - 1 ) === '.' . $allowed ) {
				return true;
			}
		}
		return false;
	}

	/** Base64 or \x-escaped runs of 400+ characters found in string literals. */
	private static function blobs( array $strings ): array {
		$out = array();
		foreach ( $strings as $s ) {
			if ( 0 === strpos( ltrim( $s, '\'"' ), 'data:' ) ) {
				continue;
			}
			// Possessive ({200,}+): a long run of \x escapes otherwise exhausts PCRE's stack, and a
			// failed match would hide the blob instead of reporting it.
			if ( preg_match_all( '#[A-Za-z0-9+/=]{400,}|(?:\\\\x[0-9a-fA-F]{2}){200,}+#', $s, $m ) ) {
				foreach ( $m[0] as $run ) {
					$out[] = $run;
				}
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Decode a blob and decide what it is.
	 *
	 * @param string $blob   Base64 or \x-escaped text.
	 * @param int    $budget Bytes the blobs in this file may still unpack to. Reduced by this blob.
	 * @return array{0:string,1:string}|null [severity, message] or null when harmless.
	 */
	private static function classify_blob( string $blob, int &$budget ): ?array {
		$data = 0 === strpos( $blob, '\\x' )
			? (string) hex2bin( str_replace( '\\x', '', $blob ) )
			: (string) base64_decode( $blob, true );

		if ( '' === $data ) {
			// Not decodable (long hashes, keys, minified identifiers): nothing hidden here.
			return null;
		}

		// Packed payloads are often compressed after encoding. Unpacking stops at a size limit,
		// so a few kilobytes that unpack to gigabytes (a "zip bomb") can't use up memory.
		// Legitimate plugins never come near the limit: data too big to check is treated as hidden code.
		if ( $budget <= 0 ) {
			return array( self::HIGH, 'Hides encoded data too large to check' );
		}
		$unpacked = self::unpack( $data, $budget );
		$budget  -= $unpacked['used'];
		if ( null !== $unpacked['data'] ) {
			$data = $unpacked['data'];
		}

		$code = '/<\?php|\beval\s*\(|\bassert\s*\(|base64_decode|gzinflate|str_rot13|\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|wp_set_auth_cookie|wp_create_user|wp_insert_user|create_function|<script\b/i';
		if ( preg_match( $code, $data ) ) {
			return array( self::HIGH, 'Hides code inside an encoded blob' );
		}
		if ( ! $unpacked['complete'] ) {
			return array( self::HIGH, 'Hides encoded data too large to check' );
		}

		// Harmless assets: SVG icons, images, fonts.
		if ( preg_match( '/^\s*(<svg|<\?xml)/i', $data ) || preg_match( '/^(\x89PNG|GIF8|\xFF\xD8\xFF|RIFF|wOF2|wOFF)/', $data ) ) {
			return null;
		}

		// Readable text or JSON: unusual, but not hidden code.
		$printable = strlen( preg_replace( '/[^\x09\x0A\x0D\x20-\x7E]/', '', $data ) ) / max( 1, strlen( $data ) );
		if ( $printable > 0.95 ) {
			return array( self::LOW, 'Adds a large block of encoded text' );
		}

		return array( self::MEDIUM, 'Adds a large encoded blob whose contents can\'t be read' );
	}

	/**
	 * Unpack raw deflate, zlib or gzip data (the formats of gzinflate(), gzuncompress() and
	 * gzdecode(), tried in that order) while holding at most about $limit bytes.
	 *
	 * The data goes in UNPACK_STEP bytes at a time. Compression can't expand data more than
	 * about 1,032 times, so one step never produces more than about 16 KB, and unpacking stops
	 * as soon as the output passes $limit.
	 *
	 * @param string $data  Decoded blob.
	 * @param int    $limit Most bytes to unpack.
	 * @return array{data:?string,complete:bool,used:int} 'data' is null when $data is not
	 *         compressed; 'complete' is false when it unpacks to more than $limit bytes;
	 *         'used' is how many bytes were unpacked.
	 */
	private static function unpack( string $data, int $limit ): array {
		$used = 0;
		if ( ! function_exists( 'inflate_init' ) ) {
			// No zlib extension: nothing can be unpacked.
			return array(
				'data'     => null,
				'complete' => true,
				'used'     => 0,
			);
		}
		// PHP's gzinflate(), gzuncompress() and gzdecode() also read the string's terminating
		// zero byte, so a stream missing its last byte still unpacks. Do the same.
		$data  .= "\0";
		$length = strlen( $data );
		foreach ( array( ZLIB_ENCODING_RAW, ZLIB_ENCODING_DEFLATE, ZLIB_ENCODING_GZIP ) as $encoding ) {
			$stream = inflate_init( $encoding );
			if ( false === $stream ) {
				continue;
			}
			$out = '';
			for ( $offset = 0; $offset < $length; $offset += self::UNPACK_STEP ) {
				// Data in another format (or not compressed at all) is an error here: try the next format.
				$part = @inflate_add( $stream, substr( $data, $offset, self::UNPACK_STEP ), ZLIB_SYNC_FLUSH ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				if ( false === $part ) {
					continue 2;
				}
				$used += strlen( $part );
				$out  .= $part;
				if ( strlen( $out ) > $limit ) {
					return array(
						'data'     => $out,
						'complete' => false,
						'used'     => $used,
					);
				}
				if ( ZLIB_STREAM_END === inflate_get_status( $stream ) ) {
					break; // Like gzinflate(), ignore anything after the end of the compressed data.
				}
			}
			// A stream that never reached its end is truncated, not compressed data (gzinflate() fails too).
			if ( '' !== $out && ZLIB_STREAM_END === inflate_get_status( $stream ) ) {
				return array(
					'data'     => $out,
					'complete' => true,
					'used'     => $used,
				);
			}
		}
		return array(
			'data'     => null,
			'complete' => true,
			'used'     => $used,
		);
	}
}
