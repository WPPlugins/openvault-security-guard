<?php
/**
 * OpenVault > Security Guard.
 *
 * @package OpenVault_Security_Guard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OpenVault_SecGuard_Admin {

	const SLUG = 'openvault-security-guard';

	public static function boot() {
		add_action(
			'admin_menu',
			static function () {
				add_options_page( __( 'Security Guard', 'openvault-security-guard' ), __( 'Security Guard', 'openvault-security-guard' ), 'manage_options', self::SLUG, array( __CLASS__, 'page' ) );
			}
		);
		add_action( 'admin_post_openvault_secguard', array( __CLASS__, 'handle' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		add_action( 'admin_init', array( __CLASS__, 'privacy' ) );
		add_action(
			'admin_enqueue_scripts',
			static function ( $hook ) {
				if ( 'settings_page_' . self::SLUG === $hook ) {
					wp_enqueue_style( 'openvault-secguard-admin', plugins_url( 'assets/admin.css', OPENVAULT_SECGUARD_FILE ), array(), OPENVAULT_SECGUARD_VERSION );
				}
			}
		);
		add_filter(
			'plugin_action_links_' . plugin_basename( OPENVAULT_SECGUARD_FILE ),
			static function ( $links ) {
				array_unshift( $links, '<a href="' . esc_url( OpenVault_SecGuard_Monitor::url() ) . '">' . esc_html__( 'Settings', 'openvault-security-guard' ) . '</a>' );
				return $links;
			}
		);
	}

	/** Suggested text for the privacy policy of the site (Settings > Privacy). */
	public static function privacy() {
		wp_add_privacy_policy_content(
			'OpenVault Security Guard',
			'<p>' . esc_html__( 'To detect intrusions, this site keeps the networks (part of the IP address) from which its administrators log in, and sends security alerts by email to the people who run it. An alert can include the login, email address, IP address and browser of the person whose request triggered it.', 'openvault-security-guard' ) . '</p>'
		);
	}

	/** What is sent, said before asking. */
	private static function core_text() {
		return __( 'To detect modified WordPress files, Security Guard needs the official checksums from WordPress.org. It would send the version and language of WordPress and the address of this site to api.wordpress.org, once for each version. No data about users or visitors.', 'openvault-security-guard' );
	}

	/** Asks for permission. Nothing is requested until an administrator presses the first button. */
	private static function core_question() {
		self::form_start();
		?>
			<p><?php echo esc_html( self::core_text() ); ?></p>
			<p class="ovsg-actions">
				<button class="button button-primary" name="do" value="core_on"><?php esc_html_e( 'Allow and check now', 'openvault-security-guard' ); ?></button>
				<button class="button" name="do" value="core_off"><?php esc_html_e( 'No, do not check core files', 'openvault-security-guard' ); ?></button>
			</p>
		</form>
		<?php
	}

	/** Open alarms, on every admin screen: the email may be in the spam folder. */
	public static function notice() {
		$screen = get_current_screen();
		if ( ! current_user_can( 'manage_options' ) || ( $screen && 'settings_page_' . self::SLUG === $screen->id ) ) {
			return;
		}
		$n = count( OpenVault_SecGuard_Monitor::open_alarms() );
		if ( $n ) {
			printf(
				'<div class="notice notice-error"><p><strong>%s</strong> <a href="%s">%s</a></p></div>',
				/* translators: %d: number of alarms */
				esc_html( sprintf( _n( 'Security Guard has %d open alarm.', 'Security Guard has %d open alarms.', $n, 'openvault-security-guard' ), $n ) ),
				esc_url( OpenVault_SecGuard_Monitor::url() ),
				esc_html__( 'Review', 'openvault-security-guard' )
			);
		}
	}

	public static function handle() {
		check_admin_referer( 'openvault_secguard' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'openvault-security-guard' ), 403 );
		}
		$do  = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$msg = 'saved';

		if ( 'save' === $do ) {
			$old = OpenVault_SecGuard_Monitor::settings();
			$new = $old;
			foreach ( array( 'email', 'access_log', 'allow' ) as $k ) {
				$new[ $k ] = isset( $_POST[ $k ] ) ? sanitize_text_field( wp_unslash( $_POST[ $k ] ) ) : '';
			}
			$emails = OpenVault_SecGuard_Monitor::split( $new['email'] );
			if ( ! $emails || $emails !== array_values( array_filter( $emails, 'is_email' ) ) ) {
				$msg = 'bad_email';
			} else {
				$new['email'] = implode( ', ', $emails );
				if ( $old['email'] !== $new['email'] ) {
					OpenVault_SecGuard_Monitor::recipients_changed( $new['email'] ); // Still goes to the old address.
				}
				update_option( 'openvault_secguard_settings', $new, false );
				$core = isset( $_POST['core'] );
				if ( '' === $old['core'] || $core !== OpenVault_SecGuard_Monitor::core_allowed() ) {
					OpenVault_SecGuard_Monitor::set_core( $core );
				}
			}
		} elseif ( 'accept' === $do ) {
			OpenVault_SecGuard_Monitor::accept();
			$msg = 'accepted';
		} elseif ( 'check' === $do ) {
			OpenVault_SecGuard_Monitor::hourly();
			$msg = 'checked';
		} elseif ( 'core_on' === $do ) {
			OpenVault_SecGuard_Monitor::set_core( true );
			OpenVault_SecGuard_Monitor::hourly();
			$msg = empty( OpenVault_SecGuard_Monitor::status()['core']['time'] ) ? 'core_fail' : 'checked';
		} elseif ( 'core_off' === $do ) {
			OpenVault_SecGuard_Monitor::set_core( false );
		} elseif ( 'test' === $do ) {
			$msg = OpenVault_SecGuard_Monitor::test() ? 'test_ok' : 'test_fail';
		} elseif ( 'lock_on' === $do || 'lock_off' === $do ) {
			$ids = isset( $_POST['ids'] ) ? array_map( 'absint', (array) wp_unslash( $_POST['ids'] ) ) : array();
			$r   = OpenVault_SecGuard_Monitor::set_lock( 'lock_on' === $do, $ids );
			if ( true !== $r ) {
				set_transient( 'openvault_secguard_error_' . get_current_user_id(), $r, 60 );
				$msg = 'error';
			}
		}
		wp_safe_redirect( add_query_arg( 'sg_msg', $msg, OpenVault_SecGuard_Monitor::url() ) );
		exit;
	}

	private static function message() {
		$k = isset( $_GET['sg_msg'] ) ? sanitize_key( wp_unslash( $_GET['sg_msg'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only chooses a text.
		$t = array(
			'saved'     => array( 'success', __( 'Settings saved.', 'openvault-security-guard' ) ),
			'accepted'  => array( 'success', __( 'The current state is now the known state.', 'openvault-security-guard' ) ),
			'checked'   => array( 'success', __( 'Check finished.', 'openvault-security-guard' ) ),
			'core_fail' => array( 'error', __( 'WordPress.org did not answer with the checksums. It will be tried again every hour.', 'openvault-security-guard' ) ),
			/* translators: %s: email addresses */
			'test_ok'   => array( 'success', sprintf( __( 'Test email sent to %s. Check that it arrives, also in the spam folder.', 'openvault-security-guard' ), implode( ', ', OpenVault_SecGuard_Monitor::recipients() ) ) ),
			'test_fail' => array( 'error', __( 'This site cannot send email, so no alert would reach you. Ask your hosting company or install an SMTP plugin.', 'openvault-security-guard' ) ),
			'bad_email' => array( 'error', __( 'Write at least one valid email address. Nothing was saved.', 'openvault-security-guard' ) ),
			'error'     => array( 'error', (string) get_transient( 'openvault_secguard_error_' . get_current_user_id() ) ),
		);
		if ( isset( $t[ $k ] ) ) {
			printf( '<div class="notice notice-%s"><p>%s</p></div>', esc_attr( $t[ $k ][0] ), esc_html( $t[ $k ][1] ) );
		}
	}

	private static function form_start() {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="openvault_secguard">';
		wp_nonce_field( 'openvault_secguard' );
	}

	private static function ago( $time ) {
		/* translators: %s: time difference, such as "5 minutes" */
		return $time ? sprintf( __( '%s ago', 'openvault-security-guard' ), human_time_diff( $time ) ) : __( 'not yet', 'openvault-security-guard' );
	}

	public static function page() {
		$s      = OpenVault_SecGuard_Monitor::settings();
		$st     = OpenVault_SecGuard_Monitor::status();
		$on     = OpenVault_SecGuard_Monitor::enabled();
		$open   = OpenVault_SecGuard_Monitor::open_alarms();
		$review = OpenVault_SecGuard_Monitor::review_list();
		$admins = OpenVault_SecGuard_Checks::admins();
		$lock   = OpenVault_SecGuard_Monitor::lock_on();
		$ids    = OpenVault_SecGuard_Monitor::lock_ids();
		$hour   = isset( $st['hourly'] ) ? $st['hourly'] : array( 'time' => 0, 'log' => '', 'procs' => false, 'uploads_ok' => true );
		$quick  = isset( $st['quick']['time'] ) ? $st['quick']['time'] : 0;
		$core   = isset( $st['core']['time'] ) ? $st['core']['time'] : 0;
		if ( ! $on ) {
			$state = array( 'off', __( 'Off', 'openvault-security-guard' ) );
		} elseif ( $open ) {
			/* translators: %d: number of alarms */
			$state = array( 'alarm', sprintf( _n( '%d open alarm', '%d open alarms', count( $open ), 'openvault-security-guard' ), count( $open ) ) );
		} else {
			$state = array( 'ok', __( 'Watching, no open alarms', 'openvault-security-guard' ) );
		}
		?>
		<div class="wrap ovsg">
			<h1><?php esc_html_e( 'Security Guard', 'openvault-security-guard' ); ?></h1>
			<?php self::message(); ?>
			<p class="ovsg-state ovsg-state-<?php echo esc_attr( $state[0] ); ?>"><?php echo esc_html( $state[1] ); ?></p>
			<?php if ( ! $on ) : ?>
				<p><?php esc_html_e( 'It is turned off in wp-config.php (OPENVAULT_SECURITY_GUARD), or this is not the main site of a network.', 'openvault-security-guard' ); ?></p>
			<?php endif; ?>

			<?php if ( $open ) : ?>
				<ul>
					<?php foreach ( $open as $a ) : ?>
						<li><?php echo esc_html( $a['text'] . ' (' . self::ago( $a['first'] ) . ')' ); ?></li>
					<?php endforeach; ?>
				</ul>
				<p><?php esc_html_e( 'Accept only what you or your team did. Accepting stops the alarm; it does not remove files or users.', 'openvault-security-guard' ); ?></p>
			<?php endif; ?>
			<?php
			if ( $on ) :
				self::form_start();
				?>
				<p class="ovsg-actions">
					<?php if ( $open ) : ?>
						<button class="button button-primary" name="do" value="accept"><?php esc_html_e( 'Accept the current state', 'openvault-security-guard' ); ?></button>
					<?php endif; ?>
					<button class="button" name="do" value="check"><?php esc_html_e( 'Check now', 'openvault-security-guard' ); ?></button>
					<button class="button" name="do" value="test"><?php esc_html_e( 'Send a test email', 'openvault-security-guard' ); ?></button>
				</p>
				</form>
			<?php endif; ?>

			<?php if ( $on && '' === $s['core'] ) : ?>
				<h2><?php esc_html_e( 'Check the WordPress core files too?', 'openvault-security-guard' ); ?></h2>
				<?php self::core_question(); ?>
			<?php endif; ?>

			<h2><?php esc_html_e( 'What is being checked', 'openvault-security-guard' ); ?></h2>
			<ul>
				<?php /* translators: %s: time */ ?>
				<li><?php echo esc_html( sprintf( __( 'Administrators, loose PHP files and must-use plugins, every 5 minutes with visits: %s', 'openvault-security-guard' ), self::ago( $quick ) ) ); ?></li>
				<?php /* translators: %s: time */ ?>
				<li><?php echo esc_html( sprintf( __( 'Uploads, plugin and theme folders and configuration files, every hour: %s', 'openvault-security-guard' ), self::ago( $hour['time'] ) ) . ( $hour['uploads_ok'] ? '' : '. ' . __( 'The uploads folder is too big to be read completely', 'openvault-security-guard' ) ) ); ?></li>
				<?php /* translators: %s: time */ ?>
				<li><?php echo esc_html( OpenVault_SecGuard_Monitor::core_allowed() ? sprintf( __( 'WordPress core files, every day: %s', 'openvault-security-guard' ), self::ago( $core ) ) : __( 'WordPress core files: not checked, they need your permission', 'openvault-security-guard' ) ); ?></li>
				<li><?php echo esc_html( $hour['procs'] ? __( 'Server processes, every hour', 'openvault-security-guard' ) : __( 'Server processes: your hosting does not allow it', 'openvault-security-guard' ) ); ?></li>
				<?php /* translators: %s: file */ ?>
				<li><?php echo esc_html( $hour['log'] ? sprintf( __( 'Access log, every hour: %s', 'openvault-security-guard' ), $hour['log'] ) : __( 'Access log: none found that can be read', 'openvault-security-guard' ) ); ?></li>
			</ul>
			<p><?php esc_html_e( 'Security Guard warns, it does not clean or replace your backups and updates. It does not look inside the folders of plugins and themes that were already installed.', 'openvault-security-guard' ); ?></p>

			<?php if ( $review ) : ?>
				<h2><?php esc_html_e( 'Already here when it was turned on', 'openvault-security-guard' ); ?></h2>
				<p><?php esc_html_e( 'They do not trigger alarms. PHP code does not usually live there, so check them once by hand.', 'openvault-security-guard' ); ?></p>
				<ul>
					<?php foreach ( $review as $x ) : ?>
						<li><?php echo esc_html( $x ); ?></li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Settings', 'openvault-security-guard' ); ?></h2>
			<?php self::form_start(); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="ovsg-email"><?php esc_html_e( 'Send alerts to', 'openvault-security-guard' ); ?></label></th>
						<td><input type="text" class="regular-text" id="ovsg-email" name="email" value="<?php echo esc_attr( implode( ', ', OpenVault_SecGuard_Monitor::recipients() ) ); ?>">
						<p class="description"><?php esc_html_e( 'Several addresses separated by commas. Better one outside this domain: whoever controls the site may control its email too.', 'openvault-security-guard' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><label for="ovsg-allow"><?php esc_html_e( 'Allowed PHP files', 'openvault-security-guard' ); ?></label></th>
						<td><input type="text" class="regular-text" id="ovsg-allow" name="allow" value="<?php echo esc_attr( $s['allow'] ); ?>">
						<p class="description"><?php esc_html_e( 'Names of files of yours that can be in the root or in wp-content, separated by commas.', 'openvault-security-guard' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><label for="ovsg-log"><?php esc_html_e( 'Access log', 'openvault-security-guard' ); ?></label></th>
						<td><input type="text" class="regular-text" id="ovsg-log" name="access_log" value="<?php echo esc_attr( $s['access_log'] ); ?>">
						<p class="description"><?php esc_html_e( 'Leave it empty to look for it (cPanel, Plesk, IONOS). Write "off" not to read it.', 'openvault-security-guard' ); ?></p></td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'WordPress core files', 'openvault-security-guard' ); ?></th>
						<td><label><input type="checkbox" name="core" value="1" aria-describedby="ovsg-core-text" <?php checked( OpenVault_SecGuard_Monitor::core_allowed() ); ?>> <?php esc_html_e( 'Compare them with the official checksums of WordPress.org', 'openvault-security-guard' ); ?></label>
						<p class="description" id="ovsg-core-text"><?php echo esc_html( self::core_text() ); ?></p></td>
					</tr>
				</table>
				<p><button class="button button-primary" name="do" value="save"><?php esc_html_e( 'Save settings', 'openvault-security-guard' ); ?></button></p>
			</form>

			<h2><?php esc_html_e( 'Lock administrators', 'openvault-security-guard' ); ?></h2>
			<p><?php esc_html_e( 'Only the users you tick can be administrators. Anyone else with that role loses its permissions on every request, even if the role was inserted straight into the database.', 'openvault-security-guard' ); ?></p>
			<p><strong><?php echo esc_html( $lock ? __( 'Locked', 'openvault-security-guard' ) : __( 'Not locked', 'openvault-security-guard' ) ); ?></strong></p>
			<?php self::form_start(); ?>
				<fieldset>
					<legend class="screen-reader-text"><?php esc_html_e( 'Users who can be administrators', 'openvault-security-guard' ); ?></legend>
					<?php foreach ( $admins as $id => $a ) : ?>
						<label><input type="checkbox" name="ids[]" value="<?php echo (int) $id; ?>" <?php checked( $ids ? in_array( $id, $ids, true ) : get_current_user_id() === $id ); ?>> <?php echo esc_html( $a['login'] . ' <' . $a['email'] . '>' ); ?></label><br>
					<?php endforeach; ?>
				</fieldset>
				<p class="ovsg-actions">
					<button class="button button-primary" name="do" value="lock_on"><?php echo esc_html( $lock ? __( 'Update the list', 'openvault-security-guard' ) : __( 'Lock administrators', 'openvault-security-guard' ) ); ?></button>
					<?php if ( $lock ) : ?>
						<button class="button" name="do" value="lock_off"><?php esc_html_e( 'Unlock', 'openvault-security-guard' ); ?></button>
					<?php endif; ?>
				</p>
				<p class="description"><?php esc_html_e( 'To add an administrator later, unlock, create the user and lock again. If you ever lock yourself out, add this line to wp-config.php:', 'openvault-security-guard' ); ?> <code>define( 'OPENVAULT_SECGUARD_ADMIN_LOCK', false );</code></p>
			</form>
		</div>
		<?php
	}
}
