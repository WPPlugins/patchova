<?php
/**
 * The only places Patchova loads WordPress helper files.
 *
 * Each follows the pattern the Plugin Handbook allows: load the core file with
 * require_once only if the function or class is missing, then use it at once.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

class Core {

	/** get_plugins(), loading wp-admin/includes/plugin.php only when needed (cron, REST). */
	public static function plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return get_plugins();
	}

	/**
	 * download_url(), loading wp-admin/includes/file.php only when needed.
	 *
	 * @return string|\WP_Error Path of the downloaded temp file.
	 */
	public static function download( string $url ) {
		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		return download_url( $url, 300 );
	}

	/**
	 * WordPress's diff classes (Text_Diff and its table renderer), loading wp-includes/wp-diff.php
	 * only when needed, the way wp_text_diff() does. False if they are still missing.
	 */
	public static function diff_classes(): bool {
		if ( ! class_exists( 'WP_Text_Diff_Renderer_Table', false ) ) {
			require_once ABSPATH . WPINC . '/wp-diff.php';
		}
		return class_exists( 'WP_Text_Diff_Renderer_Table', false ) && class_exists( 'Text_Diff', false );
	}
}
