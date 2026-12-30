<?php
/**
 * Compares what the checks see with the known state and sends the emails.
 *
 * Four layers, from cheap to expensive:
 *   1. WordPress hooks, at once: new users with permissions, roles, logins, plugins...
 *   2. Quick check every 5 minutes, at the end of a normal request: administrators read
 *      by SQL, PHP in the root and in wp-content, must-use plugins.
 *   3. Fatal errors that come from injected code.
 *   4. Hourly check by WP-Cron: PHP in uploads, new plugin and theme folders,
 *      configuration files, processes and access log. Core files, once a day, if an
 *      administrator has allowed asking WordPress.org for the checksums.
 *
 * The first check stores the current state (the baseline). Notices are sent once and then
 * become part of it. Alarms are repeated every 6 hours until they are solved or accepted.
 *
 * @package OpenVault_Security_Guard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class OpenVault_SecGuard_Monitor {

	const EVENT  = 'openvault_secguard_hourly';
	const QUICK  = 300;
	const REPEAT = 21600;

	/** @var array Findings of this request, sent together at the end. */
	private static $queue = array();

	/** @var bool Deactivated in this request: the check at the end must not write its options again. */
	private static $off = false;

	/* ---------------------------------------------------------------------- */
	/* Settings                                                                */
	/* ---------------------------------------------------------------------- */

	public static function enabled() {
		return ! ( defined( 'OPENVAULT_SECURITY_GUARD' ) && ! OPENVAULT_SECURITY_GUARD ) && ( ! is_multisite() || is_main_site() );
	}

	public static function settings() {
		$s = get_option( 'openvault_secguard_settings', array() );
		return array_merge( array( 'email' => '', 'access_log' => '', 'allow' => '', 'core' => '' ), is_array( $s ) ? $s : array() );
	}

	/** Split a list typed by hand: commas, spaces or semicolons. */
	public static function split( $text ) {
		return array_values( array_unique( array_filter( preg_split( '/[\s,;]+/', (string) $text ) ) ) );
	}

	public static function recipients() {
		$to = array_filter( self::split( self::settings()['email'] ), 'is_email' );
		return $to ? $to : array( (string) get_option( 'admin_email' ) );
	}

	public static function allowed_names() {
		return array_map( 'basename', self::split( self::settings()['allow'] ) );
	}

	/**
	 * May the plugin ask WordPress.org for the checksums of the core files? Only after an
	 * administrator says so: '' means nobody has answered yet, and nothing is sent.
	 */
	public static function core_allowed() {
		return 'yes' === self::settings()['core'];
	}

	public static function set_core( $allow ) {
		$s         = self::settings();
		$s['core'] = $allow ? 'yes' : 'no';
		update_option( 'openvault_secguard_settings', $s, false );
		self::save_status( 'core', array( 'time' => 0, 'found' => array() ) ); // Allowed: check in the next run. Not allowed: close its alarms.
		delete_option( 'openvault_secguard_core' ); // The checksums, or the last failed attempt.
	}

	private static function get( $key ) {
		$v = get_option( 'openvault_secguard_' . $key, array() );
		return is_array( $v ) ? $v : array();
	}

	/* ---------------------------------------------------------------------- */
	/* Start                                                                   */
	/* ---------------------------------------------------------------------- */

	public static function activate() {
		$s = self::settings();
		if ( '' === $s['email'] ) {
			// Fixed now: whoever takes over the site changes admin_email first.
			$s['email'] = (string) get_option( 'admin_email' );
			update_option( 'openvault_secguard_settings', $s, false );
		}
		delete_option( 'openvault_secguard_base' );
		delete_option( 'openvault_secguard_state' );
		update_option( 'openvault_secguard_next', 0, true );
		if ( ! wp_next_scheduled( self::EVENT ) ) {
			wp_schedule_event( time() + 30, 'hourly', self::EVENT );
		}
	}

	/** Turning off the alarm is the first thing an intruder with admin rights would do. */
	public static function deactivate() {
		wp_clear_scheduled_hook( self::EVENT );
		self::$off = true;
		if ( self::enabled() ) {
			self::mail( array( self::finding( 'off', 'plugin', __( 'Security Guard has been deactivated: this site is no longer being watched', 'openvault-security-guard' ), true ) ) );
		}
	}

	public static function boot() {
		if ( ! self::enabled() ) {
			return;
		}
		// Fatal errors. Two ways in, because a wp_die() handler may end the process before the shutdown functions.
		register_shutdown_function( array( __CLASS__, 'shutdown' ) );
		add_filter(
			'wp_php_error_message',
			static function ( $message, $error = null ) {
				self::on_fatal( $error );
				return $message;
			},
			1,
			2
		);
		add_action( 'plugins_loaded', array( __CLASS__, 'hooks' ), 20 );
		add_action( self::EVENT, array( __CLASS__, 'hourly' ), 10, 0 );
		add_action(
			'init',
			static function () {
				if ( ! wp_next_scheduled( self::EVENT ) ) {
					wp_schedule_event( time() + 120, 'hourly', self::EVENT );
				}
			}
		);
	}

	public static function shutdown() {
		if ( self::$off ) {
			return;
		}
		try {
			$fatal = self::on_fatal( error_get_last() );
			if ( ! $fatal && did_action( 'wp_loaded' ) && ! wp_installing() && (int) get_option( 'openvault_secguard_next', 0 ) <= time() ) {
				update_option( 'openvault_secguard_next', time() + self::QUICK, true );
				self::quick();
			}
			self::flush();
		} catch ( Throwable $e ) {
			unset( $e ); // A broken alarm must never break the site.
		}
	}

	private static function on_fatal( $e ) {
		static $done = false;
		$types = array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR );
		if ( $done || ! is_array( $e ) || ! in_array( isset( $e['type'] ) ? $e['type'] : 0, $types, true ) ) {
			return $done;
		}
		$done = true;
		try {
			if ( OpenVault_SecGuard_Checks::fatal_suspicious( $e['file'], $e['message'] ) ) {
				if ( ! function_exists( 'wp_mail' ) ) {
					require_once ABSPATH . WPINC . '/pluggable.php'; // The error came before WordPress loaded it.
				}
				// Someone running a script by hand in the server console: worth a notice, not an alarm.
				$console = 'cli' === PHP_SAPI && defined( 'WP_CLI' ) && preg_match( '#/Eval(File)?_Command\.php\(\d+\) : eval\(\)#', $e['file'] );
				/* translators: %s: file, line and error message */
				self::alert( 'fatal', sprintf( __( 'Fatal error in code that should not be there: %s', 'openvault-security-guard' ), substr( $e['file'] . ':' . $e['line'] . ' ' . $e['message'], 0, 1200 ) ), ! $console );
				self::flush();
			}
		} catch ( Throwable $t ) {
			unset( $t );
		}
		return true;
	}

	/* ---------------------------------------------------------------------- */
	/* Checks                                                                  */
	/* ---------------------------------------------------------------------- */

	/**
	 * @param string $key     Identifies the finding between checks.
	 * @param string $kind    See advice().
	 * @param string $text    What happened, in one sentence.
	 * @param bool   $grave   Alarm or notice.
	 * @param bool   $persist Is it still there in each check? Then it is repeated until solved.
	 */
	private static function finding( $key, $kind, $text, $grave, $persist = false ) {
		return compact( 'key', 'kind', 'text', 'grave', 'persist' );
	}

	private static function describe_file( $path ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$text = $path . ' (' . size_format( (int) @filesize( $path ) ) . ', ' . gmdate( 'Y-m-d H:i', (int) @filemtime( $path ) ) . ' UTC)';
		return OpenVault_SecGuard_Checks::looks_like_shell( $path ) ? $text . '. ' . __( 'It contains code typical of a web shell', 'openvault-security-guard' ) : $text;
	}

	/** Every 5 minutes. */
	public static function quick() {
		$base   = self::get( 'base' );
		$old    = $base;
		$found  = array();
		$admins = OpenVault_SecGuard_Checks::admins();

		if ( isset( $base['admins'] ) ) {
			foreach ( $admins as $id => $a ) {
				if ( ! isset( $base['admins'][ $id ] ) ) {
					/* translators: 1: user ID, 2: login, 3: email, 4: date */
					$found[] = self::finding( 'admin:' . $id, 'admin', sprintf( __( 'New administrator in the database: ID %1$d, %2$s <%3$s>, registered %4$s UTC', 'openvault-security-guard' ), $id, $a['login'], $a['email'], $a['registered'] ), true, true );
				} elseif ( $base['admins'][ $id ]['email'] !== $a['email'] ) {
					/* translators: 1: login, 2: old email, 3: new email */
					$found[] = self::finding( 'mail:' . $id, 'admin', sprintf( __( 'The email of the administrator %1$s was changed in the database from %2$s to %3$s', 'openvault-security-guard' ), $a['login'], $base['admins'][ $id ]['email'], $a['email'] ), true, true );
				}
			}
			$base['admins'] = array_intersect_key( $base['admins'], $admins );
		} else {
			$base['admins'] = $admins;
		}

		foreach ( array( 'root' => untrailingslashit( OpenVault_SecGuard_Checks::core_path() ), 'content' => OpenVault_SecGuard_Checks::content_path() ) as $zone => $dir ) {
			$now = OpenVault_SecGuard_Checks::php_in( $dir );
			if ( ! isset( $base[ $zone ] ) ) {
				$base[ $zone ] = $now;
			}
			foreach ( array_diff( $now, $base[ $zone ] ) as $x ) {
				if ( ! OpenVault_SecGuard_Checks::allowed( $zone, $x ) ) {
					/* translators: %s: file path, size and date */
					$found[] = self::finding( 'php:' . $zone . ':' . $x, 'php', sprintf( __( 'Unknown PHP file: %s', 'openvault-security-guard' ), self::describe_file( $dir . '/' . $x ) ), true, true );
				}
			}
			$base[ $zone ] = array_values( array_intersect( $base[ $zone ], $now ) );
			if ( 'content' !== $zone ) {
				continue; // The normal files of the root are WordPress core: the daily check compares them.
			}
			// A normal name (db.php, maintenance.php...) is not enough in wp-content: the code counts too.
			$shells = array();
			foreach ( $now as $x ) {
				if ( OpenVault_SecGuard_Checks::allowed( $zone, $x ) && ! in_array( $x, self::allowed_names(), true ) && OpenVault_SecGuard_Checks::looks_like_shell( $dir . '/' . $x ) ) {
					$shells[] = $x;
				}
			}
			if ( ! isset( $base['shells'] ) ) {
				$base['shells'] = $shells;
			}
			foreach ( array_diff( $shells, $base['shells'] ) as $x ) {
				/* translators: %s: file path, size and date */
				$found[] = self::finding( 'shell:' . $x, 'php', sprintf( __( 'Suspicious code in a file that WordPress loads by itself: %s', 'openvault-security-guard' ), self::describe_file( $dir . '/' . $x ) ), true, true );
			}
			$base['shells'] = array_values( array_intersect( $base['shells'], $shells ) );
		}

		$mu = OpenVault_SecGuard_Checks::mu_plugins();
		if ( isset( $base['mu'] ) ) {
			foreach ( array_diff_assoc( $mu, $base['mu'] ) as $n => $sig ) {
				$text = isset( $base['mu'][ $n ] )
					/* translators: %s: file name */
					? __( 'Must-use plugin changed: %s', 'openvault-security-guard' )
					/* translators: %s: file name */
					: __( 'New must-use plugin: %s', 'openvault-security-guard' );
				$found[] = self::finding( 'mu:' . $n . ':' . $sig, 'mu', sprintf( $text, self::describe_file( WPMU_PLUGIN_DIR . '/' . $n ) ), false );
			}
		}
		$base['mu'] = $mu;

		if ( $base !== $old ) {
			update_option( 'openvault_secguard_base', $base, false );
		}
		self::triage( $found, 'quick' );
		self::save_status( 'quick', array( 'time' => time() ) );
	}

	/** Every hour, by WP-Cron. */
	public static function hourly() {
		self::quick();
		$base   = self::get( 'base' );
		$first  = ! isset( $base['uploads'] );
		$status = self::get( 'status' );
		$found  = array();

		$up      = untrailingslashit( (string) wp_get_upload_dir()['basedir'] );
		$uploads = OpenVault_SecGuard_Checks::uploads_php( $complete );
		if ( $first || ( ! empty( $base['uploads_partial'] ) && $complete ) ) {
			$base['uploads']         = $uploads;
			$base['uploads_partial'] = ! $complete;
		} elseif ( empty( $base['uploads_partial'] ) ) {
			foreach ( array_diff( $uploads, $base['uploads'] ) as $x ) {
				/* translators: %s: file path, size and date */
				$found[] = self::finding( 'up:' . $x, 'php', sprintf( __( 'New PHP code in uploads: %s', 'openvault-security-guard' ), self::describe_file( $up . $x ) ), true, true );
			}
			if ( $complete ) {
				$base['uploads'] = array_values( array_intersect( $base['uploads'], $uploads ) );
			}
		}

		foreach ( array( 'plugins' => WP_PLUGIN_DIR, 'themes' => get_theme_root() ) as $k => $dir ) {
			$now = OpenVault_SecGuard_Checks::folders( $dir );
			foreach ( isset( $base[ $k ] ) ? array_diff( $now, $base[ $k ] ) : array() as $x ) {
				/* translators: %s: folder */
				$found[] = self::finding( $k . ':' . $x, 'plugin', sprintf( __( 'New folder: %s', 'openvault-security-guard' ), $dir . '/' . $x ), false );
			}
			$base[ $k ] = $now;
		}

		$conf = OpenVault_SecGuard_Checks::config_files();
		foreach ( isset( $base['conf'] ) ? array_diff_assoc( $conf, $base['conf'] ) : array() as $file => $md5 ) {
			if ( '-' === $md5 ) {
				/* translators: %s: file name */
				$text = __( 'Configuration file deleted: %s', 'openvault-security-guard' );
			} elseif ( '-' === ( isset( $base['conf'][ $file ] ) ? $base['conf'][ $file ] : '-' ) ) {
				/* translators: %s: file name */
				$text = __( 'Configuration file created: %s', 'openvault-security-guard' );
			} else {
				/* translators: %s: file name */
				$text = __( 'Configuration file changed: %s', 'openvault-security-guard' );
			}
			$found[] = self::finding( 'conf:' . $file . ':' . $md5, 'conf', sprintf( $text, $file ), false );
		}
		$base['conf'] = $conf;

		// Core files, once a day. In between, what was found stays open.
		$core_at = isset( $status['core']['time'] ) ? (int) $status['core']['time'] : 0;
		$core    = ! isset( $base['core'] ) || time() - $core_at > 23 * HOUR_IN_SECONDS ? OpenVault_SecGuard_Checks::core_problems() : null;
		if ( null !== $core ) {
			self::save_status( 'core', array( 'time' => time(), 'found' => $core ) );
			if ( ! isset( $base['core'] ) ) {
				$base['core'] = $core;
			}
			$base['core'] = array_intersect_key( $base['core'], $core );
		} else {
			$core = isset( $status['core']['found'] ) ? $status['core']['found'] : array();
		}
		foreach ( isset( $base['core'] ) ? array_diff_assoc( $core, $base['core'] ) : array() as $file => $md5 ) {
			$path = OpenVault_SecGuard_Checks::core_path( $file );
			// Between daily checks, forget a file that has since been removed or restored.
			$now = is_file( $path ) ? (string) md5_file( $path ) : '';
			if ( substr( $md5, -32 ) !== $now ) {
				continue;
			}
			$text = 0 === strpos( $md5, 'unknown:' )
				/* translators: %s: file path, size and date */
				? __( 'PHP file that is not part of WordPress in a core folder: %s', 'openvault-security-guard' )
				/* translators: %s: file path, size and date */
				: __( 'WordPress core file modified: %s', 'openvault-security-guard' );
			$found[] = self::finding( 'core:' . $file . ':' . $md5, 'core', sprintf( $text, self::describe_file( $path ) ), true, true );
		}

		$procs = OpenVault_SecGuard_Checks::processes();
		if ( ! isset( $base['procs'] ) ) {
			$base['procs'] = array_values( (array) $procs ); // Listed for review, see review_list().
		}
		foreach ( array_diff( (array) $procs, $base['procs'] ) as $pid => $p ) {
			/* translators: 1: process ID, 2: program */
			$found[] = self::finding( 'proc:' . md5( $p ), 'proc', sprintf( __( 'Program running from a folder that is not of the system (PID %1$d): %2$s', 'openvault-security-guard' ), $pid, $p ), true, true );
		}

		// 5 minutes of overlap with the previous check; 6 hours back at most.
		$last  = isset( $status['hourly']['time'] ) ? (int) $status['hourly']['time'] : time() - HOUR_IN_SECONDS;
		$log   = OpenVault_SecGuard_Checks::log_path();
		foreach ( OpenVault_SecGuard_Checks::log_hits( $log, max( time() - 6 * HOUR_IN_SECONDS, $last - 300 ) ) as $k => $line ) {
			/* translators: %s: line of the access log */
			$found[] = self::finding( 'log:' . $k, 'log', sprintf( __( 'Request typical of a web shell, answered with 200: %s', 'openvault-security-guard' ), $line ), true );
		}

		if ( ! isset( $base['since'] ) ) {
			$base['since'] = time();
		}
		update_option( 'openvault_secguard_base', $base, false );
		self::save_status( 'hourly', array( 'time' => time(), 'log' => $log, 'procs' => null !== $procs, 'uploads_ok' => $complete ) );
		self::triage( $found, 'hourly' );
		if ( $first && empty( $status['welcome'] ) ) {
			self::save_status( 'welcome', time() );
			self::welcome();
		}
		self::flush();
	}

	private static function save_status( $key, $value ) {
		$s         = self::get( 'status' );
		$s[ $key ] = $value;
		update_option( 'openvault_secguard_status', $s, false );
	}

	/** Decides which findings are sent now. */
	private static function triage( array $findings, $scope ) {
		$old   = self::get( 'state' );
		$state = $old;
		$seen  = array();
		foreach ( $findings as $f ) {
			$k          = $scope . ':' . $f['key'];
			$seen[ $k ] = true;
			$prev       = isset( $state[ $k ] ) ? $state[ $k ] : null;
			if ( $prev && ( ! $f['persist'] || time() - $prev['sent'] < self::REPEAT ) ) {
				continue;
			}
			$state[ $k ] = array(
				'first'   => $prev ? $prev['first'] : time(),
				'sent'    => time(),
				'text'    => $f['text'],
				'persist' => $f['persist'],
			);

			self::$queue[ $k ] = $f;
		}
		foreach ( $state as $k => $v ) {
			$solved = $v['persist'] && 0 === strpos( $k, $scope . ':' ) && ! isset( $seen[ $k ] );
			if ( $solved || ( ! $v['persist'] && time() - $v['sent'] > WEEK_IN_SECONDS ) ) {
				unset( $state[ $k ] );
			}
		}
		if ( $state !== $old ) {
			update_option( 'openvault_secguard_state', $state, false );
		}
	}

	/** Alarms still open: neither solved nor accepted. */
	public static function open_alarms() {
		return array_filter( self::get( 'state' ), static function ( $v ) {
			return $v['persist'];
		} );
	}

	/** What was already there when the baseline was stored. */
	public static function review_list() {
		$base = self::get( 'base' );
		$out  = array();
		foreach ( array( 'root' => untrailingslashit( OpenVault_SecGuard_Checks::core_path() ), 'content' => OpenVault_SecGuard_Checks::content_path() ) as $zone => $dir ) {
			foreach ( isset( $base[ $zone ] ) ? $base[ $zone ] : array() as $x ) {
				if ( ! OpenVault_SecGuard_Checks::allowed( $zone, $x ) || ( 'content' === $zone && isset( $base['shells'] ) && in_array( $x, $base['shells'], true ) ) ) {
					$out[] = $dir . '/' . $x;
				}
			}
		}
		foreach ( isset( $base['uploads'] ) ? $base['uploads'] : array() as $x ) {
			$out[] = untrailingslashit( (string) wp_get_upload_dir()['basedir'] ) . $x;
		}
		foreach ( array_keys( isset( $base['core'] ) ? $base['core'] : array() ) as $x ) {
			$out[] = OpenVault_SecGuard_Checks::core_path( $x );
		}
		return array_merge( isset( $base['procs'] ) ? $base['procs'] : array(), array_map( array( __CLASS__, 'describe_file' ), array_slice( $out, 0, 50 ) ) );
	}

	public static function status() {
		return self::get( 'status' );
	}

	public static function known_admins() {
		$base = self::get( 'base' );
		return isset( $base['admins'] ) ? $base['admins'] : OpenVault_SecGuard_Checks::admins();
	}

	/** Takes the current state as good, after a legitimate change. */
	public static function accept() {
		delete_option( 'openvault_secguard_base' );
		update_option(
			'openvault_secguard_state',
			array_filter( self::get( 'state' ), static function ( $v ) {
				return ! $v['persist'];
			} ),
			false
		);
		self::hourly();
	}

	/* ---------------------------------------------------------------------- */
	/* Emails                                                                  */
	/* ---------------------------------------------------------------------- */

	private static function advice( $kind ) {
		$t = array(
			'admin'   => __( 'If nobody in your team created or changed this administrator, remove the role, change the passwords of the database and of every administrator, and look for unknown PHP files. An administrator that appears in the database without going through WordPress means someone has access to the database.', 'openvault-security-guard' ),
			'user'    => __( 'If nobody in your team created or promoted this user, remove the role and check who was logged in at that time.', 'openvault-security-guard' ),
			'php'     => __( 'Keep a copy of the file outside the website and remove it. A loose PHP file in the root, in wp-content or in uploads is almost never legitimate. Then find out how it got there: the access log at that time is the first place to look.', 'openvault-security-guard' ),
			'core'    => __( 'WordPress never changes its own files between updates. Keep a copy of the file and reinstall WordPress from Dashboard > Updates. An unknown file is not removed by reinstalling: delete it by hand.', 'openvault-security-guard' ),
			'proc'    => __( 'It is usually a reverse shell: someone controlling the server from outside. Ask your hosting company to stop it now and to check the account.', 'openvault-security-guard' ),
			'log'     => __( 'If the URL points to a loose PHP file, that file exists and answered: keep a copy and remove it. If it goes to the home page, the 200 may be just the home page. Either way, check everything else that IP address asked for.', 'openvault-security-guard' ),
			'fatal'   => __( 'Find the file in the path. Unless your team put it there, treat the site as compromised.', 'openvault-security-guard' ),
			'conf'    => __( 'Cache and security plugins change these files too. If nothing of yours did, compare the file with your last backup: redirects and malicious code are hidden there.', 'openvault-security-guard' ),
			'mu'      => __( 'Must-use plugins run on every request and cannot be deactivated from the dashboard. If you do not recognise it, check it now.', 'openvault-security-guard' ),
			'plugin'  => __( 'If nobody in your team did this, check who was logged in and review the plugin.', 'openvault-security-guard' ),
			'login'   => __( 'If the administrator does not recognise this login, change the password and close all the sessions of that user.', 'openvault-security-guard' ),
			'option'  => __( 'This is one of the first things changed by someone who takes over a site. If it was not you, put the old value back and look for more changes.', 'openvault-security-guard' ),
			'apppass' => __( 'It gives access to the site without going through the login page. If nobody created it, revoke it in the profile of the user.', 'openvault-security-guard' ),
			'lock'    => __( 'Administrators are locked to a list. If this user is legitimate, add the ID to the list in Security Guard and give the role again. If not, delete the user and change every password.', 'openvault-security-guard' ),
		);
		return isset( $t[ $kind ] ) ? $t[ $kind ] : '';
	}

	public static function url() {
		return admin_url( 'options-general.php?page=openvault-security-guard' );
	}

	/** A finding from a hook. The same text is sent once an hour at most. */
	private static function alert( $kind, $text, $grave = true, $key = '' ) {
		$sig = 'openvault_secguard_' . md5( $kind . '|' . $text );
		if ( ! get_transient( $sig ) ) {
			set_transient( $sig, 1, HOUR_IN_SECONDS );
			self::$queue[ '' !== $key ? $key : $sig ] = self::finding( $sig, $kind, $text, $grave );
		}
	}

	private static function flush() {
		if ( self::$queue && function_exists( 'wp_mail' ) ) {
			$items       = array_values( self::$queue );
			self::$queue = array();
			self::mail( $items );
		}
	}

	private static function send( $subject, array $lines ) {
		$subject = '[' . wp_parse_url( home_url(), PHP_URL_HOST ) . '] ' . preg_replace( '/\s+/', ' ', $subject );
		$ok      = wp_mail( self::recipients(), $subject, implode( "\n", $lines ) );
		self::save_status( 'mail', array( 'time' => time(), 'ok' => $ok, 'subject' => $subject ) );
		return $ok;
	}

	private static function mail( array $items ) {
		$grave  = in_array( true, array_column( $items, 'grave' ), true );
		/* translators: %d: number of findings */
		$title  = 1 === count( $items ) ? $items[0]['text'] : sprintf( __( '%d signs of a possible intrusion', 'openvault-security-guard' ), count( $items ) );
		$lines  = array( __( 'What happened:', 'openvault-security-guard' ) );
		$advice = array();
		foreach ( $items as $i ) {
			$lines[]                 = '- ' . ( $i['grave'] ? '[' . __( 'ALARM', 'openvault-security-guard' ) . '] ' : '' ) . $i['text'];
			$advice[ $i['kind'] ] = '- ' . self::advice( $i['kind'] );
		}
		$lines[] = '';
		$lines[] = __( 'What to do:', 'openvault-security-guard' );
		$lines   = array_merge( $lines, array_values( $advice ), array( '' ), self::context(), array( '' ) );
		$lines[] = __( 'If you made this change yourself, open Security Guard and press "Accept the current state". Alarms are repeated every 6 hours until then:', 'openvault-security-guard' );
		$lines[] = self::url();
		return self::send( ( $grave ? __( 'ALARM', 'openvault-security-guard' ) : __( 'Notice', 'openvault-security-guard' ) ) . ': ' . ( mb_strlen( $title ) > 110 ? mb_substr( $title, 0, 109 ) . '…' : $title ), $lines );
	}

	/** Who was behind the request in progress. */
	private static function context() {
		$get = static function ( $k ) {
			return isset( $_SERVER[ $k ] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ), 0, 300 ) : '';
		};
		if ( wp_doing_cron() ) {
			$request = 'WP-Cron';
		} elseif ( defined( 'WP_CLI' ) && WP_CLI ) {
			$request = 'WP-CLI';
		} else {
			$request = $get( 'REQUEST_METHOD' ) . ' ' . $get( 'REQUEST_URI' ) . ' (' . trim( $get( 'REMOTE_ADDR' ) . ' ' . $get( 'HTTP_X_FORWARDED_FOR' ) ) . ', ' . $get( 'HTTP_USER_AGENT' ) . ')';
		}
		$user = function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null;
		return array(
			/* translators: %s: date */
			sprintf( __( 'When: %s UTC', 'openvault-security-guard' ), gmdate( 'Y-m-d H:i:s' ) ),
			/* translators: %s: request */
			sprintf( __( 'Request during which it was detected: %s', 'openvault-security-guard' ), $request ),
			/* translators: %s: login */
			sprintf( __( 'Logged-in user: %s', 'openvault-security-guard' ), $user && $user->ID ? $user->user_login : '-' ),
		);
	}

	/** First email: proves that alerts arrive and lists what needs a human look. */
	private static function welcome() {
		$lines = array(
			__( 'Security Guard is now watching this site. If you are reading this, alerts reach you.', 'openvault-security-guard' ),
			'',
			__( 'These are the administrators right now. Check that you know them all:', 'openvault-security-guard' ),
		);
		foreach ( self::known_admins() as $id => $a ) {
			$lines[] = '- ' . $a['login'] . ' <' . $a['email'] . '> (ID ' . $id . ')';
		}
		$review = self::review_list();
		if ( $review ) {
			$lines[] = '';
			$lines[] = __( 'These files were already here and are not where PHP code usually lives. They will not trigger alarms, so check them once by hand:', 'openvault-security-guard' );
			foreach ( $review as $x ) {
				$lines[] = '- ' . $x;
			}
		}
		if ( ! self::core_allowed() ) {
			$lines[] = '';
			$lines[] = __( 'The WordPress core files are not being checked. It needs your permission to ask WordPress.org for the official checksums: you can give it in the settings.', 'openvault-security-guard' );
		}
		$lines[] = '';
		$lines[] = self::url();
		self::send( __( 'Security Guard is on', 'openvault-security-guard' ), $lines );
	}

	/** Tells the old address before alerts stop going there. */
	public static function recipients_changed( $new ) {
		/* translators: %s: email addresses */
		self::mail( array( self::finding( 'to', 'option', sprintf( __( 'From now on Security Guard sends its alerts to %s and not to this address', 'openvault-security-guard' ), $new ), true ) ) );
	}

	public static function test() {
		return self::send( __( 'Security Guard test', 'openvault-security-guard' ), array( __( 'This is a test. You do not have to do anything.', 'openvault-security-guard' ), '', self::url() ) );
	}

	/* ---------------------------------------------------------------------- */
	/* WordPress hooks                                                         */
	/* ---------------------------------------------------------------------- */

	private static function label( $user_id ) {
		$u = get_userdata( $user_id );
		return $u ? $u->user_login . ' <' . $u->user_email . '> (ID ' . $user_id . ')' : 'ID ' . $user_id;
	}

	/**
	 * A logged-in administrator did it: the hook already tells, so it goes to the baseline
	 * and the quick check does not repeat it. Without a session it keeps ringing.
	 */
	private static function trust( $user_id ) {
		$base   = self::get( 'base' );
		$admins = OpenVault_SecGuard_Checks::admins();
		if ( isset( $base['admins'], $admins[ $user_id ] ) && is_user_logged_in() ) {
			$base['admins'][ $user_id ] = $admins[ $user_id ];
			update_option( 'openvault_secguard_base', $base, false );
		}
	}

	public static function hooks() {
		$roles = array( 'administrator', 'editor', 'shop_manager' );

		add_action(
			'user_register',
			static function ( $user_id ) use ( $roles ) {
				$u = get_userdata( $user_id );
				if ( ! $u || ( ! array_intersect( $u->roles, $roles ) && ! user_can( $u, 'edit_posts' ) ) ) {
					return;
				}
				$admin = in_array( 'administrator', $u->roles, true );
				/* translators: 1: user, 2: roles */
				self::alert( $admin ? 'admin' : 'user', sprintf( __( 'New user with permissions: %1$s, role %2$s', 'openvault-security-guard' ), self::label( $user_id ), implode( ', ', $u->roles ) ), $admin || in_array( 'shop_manager', $u->roles, true ), 'user:' . $user_id );
				if ( $admin && current_user_can( 'promote_users' ) ) {
					self::trust( $user_id );
				}
			},
			99
		);

		// Runs for set_role() and add_role().
		add_action(
			'add_user_role',
			static function ( $user_id, $role ) use ( $roles ) {
				$u = get_userdata( $user_id );
				if ( ! in_array( $role, $roles, true ) || isset( self::$queue[ 'user:' . $user_id ] ) || ( $u && strtotime( $u->user_registered . ' UTC' ) > time() - 60 ) ) {
					return; // A sign-up in progress is reported by user_register.
				}
				/* translators: 1: role, 2: user */
				self::alert( 'administrator' === $role ? 'admin' : 'user', sprintf( __( 'Role %1$s given to %2$s', 'openvault-security-guard' ), $role, self::label( $user_id ) ), true, 'user:' . $user_id );
				if ( 'administrator' === $role && current_user_can( 'promote_users' ) && get_current_user_id() !== (int) $user_id ) {
					self::trust( $user_id );
				}
			},
			99,
			2
		);

		add_action(
			'profile_update',
			static function ( $user_id, $old ) {
				$u = get_userdata( $user_id );
				if ( $u && $old && user_can( $u, 'manage_options' ) && $old->user_email !== $u->user_email ) {
					/* translators: 1: login, 2: old email, 3: new email */
					self::alert( 'admin', sprintf( __( 'The email of the administrator %1$s changed from %2$s to %3$s', 'openvault-security-guard' ), $u->user_login, $old->user_email, $u->user_email ) );
					if ( current_user_can( 'edit_user', $user_id ) ) {
						self::trust( $user_id );
					}
				}
			},
			99,
			2
		);

		// Administrator logging in from a network (/24 or /64) not seen before.
		add_action(
			'wp_login',
			static function ( $login, $user = null ) {
				if ( ! $user || ! user_can( $user, 'manage_options' ) ) {
					return;
				}
				$ip = '';
				foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR' ) as $k ) {
					$ip = isset( $_SERVER[ $k ] ) ? trim( explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ) )[0] ) : '';
					if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
						break;
					}
				}
				if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					return;
				}
				$net  = bin2hex( substr( inet_pton( $ip ), 0, false === strpos( $ip, ':' ) ? 3 : 8 ) );
				$seen = get_user_meta( $user->ID, 'openvault_secguard_nets', true );
				$seen = is_array( $seen ) ? $seen : array();
				if ( isset( $seen[ $net ] ) ) {
					return;
				}
				if ( $seen ) {
					/* translators: 1: login, 2: IP address */
					self::alert( 'login', sprintf( __( 'The administrator %1$s logged in from %2$s, a network not used before', 'openvault-security-guard' ), $login, $ip ), false );
				}
				$seen[ $net ] = time();
				update_user_meta( $user->ID, 'openvault_secguard_nets', array_slice( $seen, -30, null, true ) );
			},
			99,
			2
		);

		add_action(
			'wp_create_application_password',
			static function ( $user_id, $item ) {
				/* translators: 1: password name, 2: user */
				self::alert( 'apppass', sprintf( __( 'Application password "%1$s" created for %2$s', 'openvault-security-guard' ), isset( $item['name'] ) ? $item['name'] : '', self::label( $user_id ) ) );
			},
			99,
			2
		);

		add_action(
			'activated_plugin',
			static function ( $plugin ) {
				if ( plugin_basename( OPENVAULT_SECGUARD_FILE ) !== $plugin ) {
					/* translators: %s: plugin file */
					self::alert( 'plugin', sprintf( __( 'Plugin activated: %s', 'openvault-security-guard' ), $plugin ), false );
				}
			},
			99
		);

		add_action(
			'upgrader_process_complete',
			static function ( $upgrader, $extra ) {
				if ( ! isset( $extra['action'], $extra['type'] ) || 'install' !== $extra['action'] || ! in_array( $extra['type'], array( 'plugin', 'theme' ), true ) ) {
					return;
				}
				$name = isset( $upgrader->result['destination_name'] ) ? (string) $upgrader->result['destination_name'] : '?';
				/* translators: %s: plugin or theme folder */
				self::alert( 'plugin', sprintf( 'theme' === $extra['type'] ? __( 'Theme installed: %s', 'openvault-security-guard' ) : __( 'Plugin installed: %s', 'openvault-security-guard' ), $name ), false );
				// Already told: the hourly check must not report the folder again.
				$base = self::get( 'base' );
				$key  = $extra['type'] . 's';
				if ( isset( $base[ $key ] ) ) {
					$base[ $key ][] = $name;
					update_option( 'openvault_secguard_base', $base, false );
				}
			},
			99,
			2
		);

		add_action(
			'switch_theme',
			static function ( $name ) {
				/* translators: %s: theme name */
				self::alert( 'option', sprintf( __( 'Active theme changed to %s', 'openvault-security-guard' ), $name ), false );
			},
			99
		);

		foreach ( array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' ) as $opt ) {
			add_action(
				'update_option_' . $opt,
				static function ( $old, $new, $option ) {
					/* translators: 1: setting, 2: old value, 3: new value */
					self::alert( 'option', sprintf( __( 'Critical setting changed: %1$s, from "%2$s" to "%3$s"', 'openvault-security-guard' ), $option, is_scalar( $old ) ? $old : '?', is_scalar( $new ) ? $new : '?' ) );
				},
				99,
				3
			);
		}

		if ( self::lock_on() ) {
			self::lock_hooks();
		}
	}

	/* ---------------------------------------------------------------------- */
	/* Locked administrators                                                   */
	/* ---------------------------------------------------------------------- */

	/** @return int[] */
	public static function lock_ids() {
		$l = self::get( 'lock' );
		return isset( $l['ids'] ) ? array_map( 'intval', $l['ids'] ) : array();
	}

	/** Never with an empty list: it would leave the site without administrators. */
	public static function lock_on() {
		$l = self::get( 'lock' );
		return ! ( defined( 'OPENVAULT_SECGUARD_ADMIN_LOCK' ) && ! OPENVAULT_SECGUARD_ADMIN_LOCK ) && ! empty( $l['on'] ) && self::lock_ids();
	}

	/** @return true|string True, or why it cannot be done. */
	public static function set_lock( $on, array $ids ) {
		$ids = array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );
		if ( $on ) {
			if ( ! in_array( get_current_user_id(), $ids, true ) ) {
				return __( 'You would lose your own administrator permissions: include yourself in the list.', 'openvault-security-guard' );
			}
			foreach ( $ids as $id ) {
				if ( ! get_userdata( $id ) ) {
					/* translators: %d: user ID */
					return sprintf( __( 'There is no user with ID %d.', 'openvault-security-guard' ), $id );
				}
			}
		}
		update_option( 'openvault_secguard_lock', array( 'on' => (bool) $on, 'ids' => $ids ), true );
		return true;
	}

	private static function lock_hooks() {
		$ids  = self::lock_ids();
		$caps = array_flip(
			array(
				'manage_options', 'install_plugins', 'activate_plugins', 'update_plugins', 'delete_plugins', 'edit_plugins',
				'upload_plugins', 'install_themes', 'upload_themes', 'switch_themes', 'update_themes', 'delete_themes', 'edit_themes',
				'edit_theme_options', 'update_core', 'edit_files', 'export', 'import', 'unfiltered_upload', 'unfiltered_html',
				'create_users', 'edit_users', 'delete_users', 'promote_users', 'remove_users', 'list_users', 'administrator', 'manage_woocommerce',
			)
		);

		add_filter(
			'user_has_cap',
			static function ( $allcaps, $req, $args, $user ) use ( $ids, $caps ) {
				static $told = array();
				if ( empty( $user->ID ) || in_array( (int) $user->ID, $ids, true )
					|| ( ! in_array( 'administrator', (array) $user->roles, true ) && empty( $allcaps['manage_options'] ) && empty( $allcaps['administrator'] ) ) ) {
					return $allcaps;
				}
				if ( ! isset( $told[ $user->ID ] ) ) {
					$told[ $user->ID ] = true;
					/* translators: %s: user */
					self::alert( 'lock', sprintf( __( 'Administrator outside the list: %s. The administrator permissions are being removed on every request', 'openvault-security-guard' ), self::label( $user->ID ) ), true, 'lock:' . $user->ID );
				}
				return array_diff_key( $allcaps, $caps );
			},
			9999,
			4
		);

		add_filter(
			'editable_roles',
			static function ( $roles ) use ( $ids ) {
				if ( ! in_array( get_current_user_id(), $ids, true ) ) {
					unset( $roles['administrator'] );
				}
				return $roles;
			},
			9999
		);

		// Whoever gets the role through WordPress without being on the list becomes a subscriber.
		$demote = static function ( $user_id ) use ( $ids ) {
			static $busy = false;
			$u = $busy || in_array( (int) $user_id, $ids, true ) ? false : get_userdata( $user_id );
			if ( ! $u || ! in_array( 'administrator', $u->roles, true ) ) {
				return;
			}
			$busy = true; // set_role() fires these hooks again.
			$u->set_role( 'subscriber' );
			$busy = false;
			/* translators: %s: user */
			self::alert( 'lock', sprintf( __( 'Administrator role given to %s, who is not on the list: changed to subscriber', 'openvault-security-guard' ), self::label( $user_id ) ), true, 'user:' . $user_id );
		};
		foreach ( array( 'set_user_role', 'add_user_role', 'user_register' ) as $hook ) {
			add_action( $hook, $demote, 1, 1 );
		}
	}
}
