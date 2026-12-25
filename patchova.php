<?php
/**
 * Plugin Name:       Patchova – Update Review & Takeover Alerts
 * Description:       Reviews plugin updates before they install. Diffs the new version against the installed one, flags risky changes and holds suspicious updates until you approve them.
 * Version:           1.0.0
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Al-Amin Ajao
 * Author URI:        https://profiles.wordpress.org/amin0007/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       patchova
 */

defined( 'ABSPATH' ) || exit;

define( 'PATCHOVA_VERSION', '1.0.0' );
define( 'PATCHOVA_FILE', __FILE__ );
define( 'PATCHOVA_DIR', plugin_dir_path( __FILE__ ) );
define( 'PATCHOVA_URL', plugin_dir_url( __FILE__ ) );

require_once PATCHOVA_DIR . 'includes/class-core.php';
require_once PATCHOVA_DIR . 'includes/class-differ.php';
require_once PATCHOVA_DIR . 'includes/class-scanner.php';
require_once PATCHOVA_DIR . 'includes/class-store.php';
require_once PATCHOVA_DIR . 'includes/class-settings.php';
require_once PATCHOVA_DIR . 'includes/class-reviewer.php';
require_once PATCHOVA_DIR . 'includes/class-interceptor.php';
require_once PATCHOVA_DIR . 'includes/class-ownership.php';
require_once PATCHOVA_DIR . 'includes/class-notifier.php';
require_once PATCHOVA_DIR . 'includes/class-rest.php';
require_once PATCHOVA_DIR . 'includes/class-admin.php';

add_action( 'plugins_loaded', array( 'Patchova\\Interceptor', 'init' ) );
add_action( 'plugins_loaded', array( 'Patchova\\Ownership', 'init' ) );
add_action( 'plugins_loaded', array( 'Patchova\\Notifier', 'init' ) );
add_action( 'plugins_loaded', array( 'Patchova\\Rest', 'init' ) );
add_action( 'plugins_loaded', array( 'Patchova\\Admin', 'init' ) );

register_activation_hook( __FILE__, array( 'Patchova\\Ownership', 'maybe_schedule' ) );
register_deactivation_hook( __FILE__, array( 'Patchova\\Ownership', 'unschedule' ) );
