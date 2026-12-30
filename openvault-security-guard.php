<?php
/**
 * Plugin Name:       OpenVault Security Guard
 * Plugin URI:        https://openvault.pro/plugins/openvault-security-guard
 * Description:       Emails you when someone gets into your WordPress: new administrators (also the ones inserted straight into the database), web shells and stray PHP files, altered core files, new must-use plugins and suspicious server processes. Can also lock the administrator role to a list of users.
 * Version:           1.0.2
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            OpenVault
 * Author URI:        https://openvault.pro
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       openvault-security-guard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'OPENVAULT_SECGUARD_VERSION', '1.0.2' );
define( 'OPENVAULT_SECGUARD_FILE', __FILE__ );

require_once __DIR__ . '/includes/openvault-menu.php';
require_once __DIR__ . '/includes/class-openvault-secguard-checks.php';
require_once __DIR__ . '/includes/class-openvault-secguard-monitor.php';
require_once __DIR__ . '/includes/class-openvault-secguard-admin.php';

register_activation_hook( __FILE__, array( 'OpenVault_SecGuard_Monitor', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'OpenVault_SecGuard_Monitor', 'deactivate' ) );

OpenVault_SecGuard_Monitor::boot();
if ( is_admin() ) {
	OpenVault_SecGuard_Admin::boot();
}
