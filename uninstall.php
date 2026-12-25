<?php
/**
 * Runs when the plugin is deleted from the Plugins screen.
 * Removes everything Patchova stored: reviews, ownership history, settings, its daily check
 * and each user's dismissed-notice flag.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

$patchova_cleanup = static function () {
	delete_option( 'patchova_reviews' );
	delete_option( 'patchova_ownership' );
	delete_option( 'patchova_settings' );
	wp_clear_scheduled_hook( 'patchova_ownership_check' );
};

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $patchova_site_id ) {
		switch_to_blog( $patchova_site_id );
		$patchova_cleanup();
		restore_current_blog();
	}
} else {
	$patchova_cleanup();
}

// Per-user flag for the dismissed admin notice (user meta is shared by all sites in a network).
delete_metadata( 'user', 0, 'patchova_dismissed_notice', '', true );
