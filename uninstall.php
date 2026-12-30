<?php
/**
 * Removes the plugin's own options. Touches nothing else: no users, no files.
 *
 * @package OpenVault_Security_Guard
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

foreach ( array( 'settings', 'lock', 'base', 'state', 'next', 'status', 'core' ) as $openvault_secguard_key ) {
	delete_option( 'openvault_secguard_' . $openvault_secguard_key );
}
delete_metadata( 'user', 0, 'openvault_secguard_nets', '', true );
wp_clear_scheduled_hook( 'openvault_secguard_hourly' );

// Short-lived marks that avoid repeated emails: their names are not fixed.
global $wpdb;
$openvault_secguard_marks = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( '_transient_openvault_secguard_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
foreach ( $openvault_secguard_marks as $openvault_secguard_key ) {
	delete_transient( substr( $openvault_secguard_key, strlen( '_transient_' ) ) );
}
