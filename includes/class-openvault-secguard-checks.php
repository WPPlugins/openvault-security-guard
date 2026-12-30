<?php
/**
 * What the site looks like right now. Everything here only reads: files, the users
 * tables, /proc and the access log. Nothing here runs a command, on purpose: calling a
 * function listed in disable_functions is a fatal error in PHP 8.
 *
 * @package OpenVault_Security_Guard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir and files deleted halfway raise warnings we expect.
// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and cannot read a file in parts.

final class OpenVault_SecGuard_Checks {

	const LOG_TAIL = 16777216; // Only the last 16 MB of the access log.

	public static function is_php( $name ) {
		return (bool) preg_match( '/\.(php[0-9]?|phtml|pht|phar|inc)$/i', (string) $name );
	}

	/* ---------------------------------------------------------------------- */
	/* Locations                                                               */
	/* ---------------------------------------------------------------------- */

	/**
	 * A file or folder of WordPress core, which is what this plugin compares with the official
	 * checksums. ABSPATH is where core lives; get_home_path() is not the same folder when
	 * WordPress is installed in a subdirectory.
	 */
	public static function core_path( $file = '' ) {
		return trailingslashit( wp_normalize_path( ABSPATH ) ) . $file;
	}

	/** The content folder, also when the site has moved it. WordPress has no function for its path, only for its URL. */
	public static function content_path() {
		return untrailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
	}

	public static function uploads_path() {
		return untrailingslashit( wp_normalize_path( (string) wp_get_upload_dir()['basedir'] ) );
	}

	/** Home folder of the hosting account, as the system has it. '' when unknown or when it is a system folder. */
	public static function account_home() {
		$user = function_exists( 'posix_getpwuid' ) && function_exists( 'posix_geteuid' ) ? @posix_getpwuid( posix_geteuid() ) : false;
		$home = is_array( $user ) && ! empty( $user['dir'] ) ? $user['dir'] : (string) getenv( 'HOME' );
		$home = untrailingslashit( wp_normalize_path( $home ) );
		// Service accounts have homes such as /, /bin or /nonexistent: every normal program would look suspicious.
		if ( '' === $home || '/' !== $home[0] || preg_match( '#^/(?:(?:usr|s?bin|lib\w*|etc|opt|proc|sys|dev|run|nonexistent)(?:/.*)?|home|var|srv|mnt)$#', $home ) ) {
			return '';
		}
		return $home;
	}

	/* ---------------------------------------------------------------------- */
	/* Users                                                                   */
	/* ---------------------------------------------------------------------- */

	/**
	 * Administrators read straight from usermeta: an INSERT by SQL fires no hook and a
	 * plugin can hide a user from get_users().
	 *
	 * @return array<int,array{login:string,email:string,registered:string}>
	 */
	public static function admins() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the point is to skip the API and its cache.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT m.user_id, u.user_login, u.user_email, u.user_registered FROM {$wpdb->usermeta} m LEFT JOIN {$wpdb->users} u ON u.ID = m.user_id WHERE m.meta_key = %s AND m.meta_value LIKE %s",
				$wpdb->get_blog_prefix() . 'capabilities',
				'%' . $wpdb->esc_like( '"administrator"' ) . '%'
			)
		);
		$out = array();
		foreach ( (array) $rows as $r ) {
			$out[ (int) $r->user_id ] = array(
				'login'      => null === $r->user_login ? '?' : (string) $r->user_login,
				'email'      => (string) $r->user_email,
				'registered' => (string) $r->user_registered,
			);
		}
		ksort( $out );
		return $out;
	}

	/* ---------------------------------------------------------------------- */
	/* Files                                                                   */
	/* ---------------------------------------------------------------------- */

	/** Loose PHP files (hidden ones too) in a folder, not recursive. */
	public static function php_in( $dir ) {
		$out = array();
		foreach ( (array) @scandir( $dir ) as $x ) {
			if ( self::is_php( $x ) && @is_file( $dir . '/' . $x ) ) {
				$out[] = $x;
			}
		}
		sort( $out );
		return $out;
	}

	/**
	 * MD5 of every core file for the installed version. Cached per version and locale;
	 * only the core check ($fetch) goes to the network, and only if an administrator has
	 * allowed it in the settings. Null if there is no data yet.
	 *
	 * @return array<string,string>|null
	 */
	public static function core_sums( $fetch = false ) {
		global $wp_local_package;
		$version = get_bloginfo( 'version' );
		$locale  = ! empty( $wp_local_package ) ? (string) $wp_local_package : 'en_US';
		$key     = $version . '|' . $locale;
		$cache   = get_option( 'openvault_secguard_core' );
		$same    = is_array( $cache ) && isset( $cache['key'] ) && $cache['key'] === $key;
		if ( $same && ! empty( $cache['files'] ) ) {
			return $cache['files'];
		}
		// After a network failure, wait for the next hourly run.
		if ( ! $fetch || ! OpenVault_SecGuard_Monitor::core_allowed() || ( $same && time() - (int) $cache['failed'] < 50 * MINUTE_IN_SECONDS ) ) {
			return null;
		}
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$sums = get_core_checksums( $version, $locale );
		if ( ! is_array( $sums ) && 'en_US' !== $locale ) {
			$sums = get_core_checksums( $version, 'en_US' );
		}
		if ( ! is_array( $sums ) || ! $sums ) {
			update_option( 'openvault_secguard_core', array( 'key' => $key, 'failed' => time() ), false );
			return null;
		}
		foreach ( array_keys( $sums ) as $file ) {
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				unset( $sums[ $file ] ); // Bundled themes and plugins are updated on their own.
			}
		}
		update_option( 'openvault_secguard_core', array( 'key' => $key, 'files' => $sums ), false );
		return $sums;
	}

	/**
	 * Core files that do not match, and PHP files inside wp-admin and wp-includes that
	 * WordPress does not ship. Null when it cannot be checked now.
	 *
	 * @return array<string,string>|null File => current md5, or "unknown:<md5>".
	 */
	public static function core_problems() {
		if ( ! OpenVault_SecGuard_Monitor::core_allowed() ) {
			return null;
		}
		// Halfway through an update the files belong to two versions.
		if ( get_option( 'core_updater.lock' ) || get_option( 'auto_updater.lock' ) ) {
			return null;
		}
		$sums = self::core_sums( true );
		if ( ! $sums ) {
			return null;
		}
		$out = array();
		foreach ( $sums as $file => $md5 ) {
			if ( 'wp-config-sample.php' === $file || ! preg_match( '/\.(php|js)$/', $file ) || ! @is_file( self::core_path( $file ) ) ) {
				continue;
			}
			$now = (string) @md5_file( self::core_path( $file ) );
			if ( '' !== $now && $now !== $md5 ) {
				$out[ $file ] = $now;
			}
		}
		foreach ( array( 'wp-admin', WPINC ) as $dir ) {
			foreach ( self::walk( self::core_path( $dir ), 10 ) as $o ) {
				$file = $dir . substr( wp_normalize_path( $o->getPathname() ), strlen( self::core_path( $dir ) ) );
				if ( self::is_php( $file ) && ! isset( $sums[ $file ] ) && ! self::inert_php( $o->getPathname() ) ) {
					$out[ $file ] = 'unknown:' . (string) @md5_file( $o->getPathname() );
				}
			}
		}
		return $out;
	}

	/** Files under a folder, with a time budget. $complete tells whether it got to the end. */
	private static function walk( $dir, $seconds, &$complete = null ) {
		$complete = true;
		$start    = microtime( true );
		$n        = 0;
		if ( ! @is_dir( $dir ) ) {
			return;
		}
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $it as $o ) {
				if ( 0 === ( ++$n % 1000 ) && microtime( true ) - $start > $seconds ) {
					$complete = false;
					return;
				}
				if ( $o->isFile() ) {
					yield $o;
				}
			}
		} catch ( Throwable $e ) {
			$complete = false;
		}
	}

	/** Is this PHP file normal there? Zones: "root" (WordPress root) and "content" (wp-content root). */
	public static function allowed( $zone, $name ) {
		if ( in_array( $name, OpenVault_SecGuard_Monitor::allowed_names(), true ) ) {
			return true;
		}
		if ( 'root' === $zone ) {
			$core = self::core_sums();
			$core = $core ? array_keys( $core ) : array(
				'index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-config-sample.php',
				'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php',
				'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php',
			);
			return 'wp-config.php' === $name || in_array( $name, $core, true )
				// Connectors and firewalls of other security plugins that live in the root.
				|| (bool) preg_match( '/^(bv_connector_[0-9a-f]+\.php|malcare-waf\.php|wordfence-waf\.php)$/', $name );
		}
		return in_array(
			$name,
			array(
				'index.php', 'advanced-cache.php', 'object-cache.php', 'db.php', 'db-error.php', 'install.php',
				'maintenance.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php',
				'blog-inactive.php', 'blog-suspended.php',
				'sgs_encrypt_key.php', // Security Optimizer, by SiteGround.
			),
			true
		);
	}

	/**
	 * A PHP file that cannot do anything: empty, an opening tag and comments (the "Silence
	 * is golden" files), or one that stops before anything else. Security plugins store data
	 * that way (Sucuri, All-In-One Security). Judged by its content, never by its name.
	 */
	public static function inert_php( $path ) {
		$size = (int) @filesize( $path );
		if ( 0 === $size ) {
			return @is_readable( $path );
		}
		// The first statement is exit or __halt_compiler: PHP never gets to the rest.
		$ws = '[ \t\r\n]++|(?://|\#)(?:(?!\?' . '>)[^\r\n])*+(?=[\r\n])|/\*.*?\*/';
		if ( preg_match( '~\A(?:\xEF\xBB\xBF)?<\?php(?=[ \t\r\n])(?:' . $ws . ')*+(?:__halt_compiler[ \t]*\([ \t]*\)|(?:exit|die)[ \t]*(?:\([ \t]*\d*[ \t]*\))?)[ \t]*(?:;|\?' . '>)~si', (string) @file_get_contents( $path, false, null, 0, 4096 ) ) ) {
			return true;
		}
		$c = $size > 512 ? false : @file_get_contents( $path );
		if ( ! is_string( $c ) ) {
			return false;
		}
		$c     = preg_replace( '/^\xEF\xBB\xBF/', '', $c );
		$close = strpos( $c, '?>' );
		// One block only: a closing tag inside a line comment ends the block, and a second opening tag would run.
		if ( substr_count( $c, '<?' ) > 1 || ( false !== $close && '' !== trim( substr( $c, $close + 2 ) ) ) ) {
			return false;
		}
		return (bool) preg_match( '~^\s*(<\?php\b)?(\s+|//[^\n]*|#[^\n]*|/\*.*?\*/)*(\?>)?\s*$~s', $c );
	}

	/**
	 * A PHP file that only returns literal data ("return array( ... );"), as some plugins
	 * cache. The only parenthesis allowed is the one of "array(", so no call fits.
	 */
	public static function data_php( $path ) {
		$size = (int) @filesize( $path );
		$c    = $size > 0 && $size <= 4194304 ? @file_get_contents( $path ) : false;
		if ( ! is_string( $c ) ) {
			return false;
		}
		$ws = '[ \t\r\n]++|//(?:(?!\?' . '>)[^\r\n])*+(?=[\r\n])|/\*.*?\*/';
		if ( ! preg_match( '~\A<\?php(?=[ \t\r\n])(?:' . $ws . ')*+(?:defined[ \t]*\([ \t]*\'ABSPATH\'[ \t]*\)[ \t]*\|\|[ \t]*exit[ \t]*;(?:' . $ws . ')*+)?return\b~s', $c, $m ) ) {
			return false;
		}
		$pos   = strlen( $m[0] );
		$len   = strlen( $c );
		$token = '~\G(?:' . $ws . '|\'(?:[^\'\\\\]++|\\\\.)*+\'|\d++(?:\.\d++)?\b|(?:true|false|null)\b|array[ \t\r\n]*+\(|=>|[\[\]),-]){1,64}+~si';
		while ( $pos < $len && ';' !== $c[ $pos ] ) {
			if ( ! preg_match( $token, $c, $m, 0, $pos ) ) {
				return false;
			}
			$pos += strlen( $m[0] );
		}
		return $pos < $len && '' === trim( substr( $c, $pos + 1 ), " \t\r\n" );
	}

	/** PHP code hidden in a file that does not look like PHP: an icon or a dotfile, the usual hiding places. */
	private static function disguised( $path, $name ) {
		if ( ! preg_match( '/(^\.|\.ico$)/i', $name ) ) {
			return false;
		}
		$c = @file_get_contents( $path, false, null, 0, 65536 );
		return is_string( $c ) && false !== stripos( $c, '<?php' );
	}

	/**
	 * PHP anywhere in uploads.
	 *
	 * @return string[] Paths relative to uploads.
	 */
	public static function uploads_php( &$complete = null ) {
		$up  = self::uploads_path();
		$out = array();
		foreach ( self::walk( $up, 20, $complete ) as $o ) {
			$path = $o->getPathname();
			$name = $o->getFilename();
			if ( self::is_php( $name ) ? ! self::inert_php( $path ) && ! self::data_php( $path ) : self::disguised( $path, $name ) ) {
				$out[] = substr( wp_normalize_path( $path ), strlen( $up ) );
				if ( count( $out ) >= 5000 ) {
					break;
				}
			}
		}
		sort( $out );
		return $out;
	}

	/** Must-use plugins: name => mtime:size. */
	public static function mu_plugins() {
		$out = array();
		foreach ( (array) glob( WPMU_PLUGIN_DIR . '/*' ) as $f ) {
			if ( is_file( $f ) ) {
				$out[ basename( $f ) ] = (int) @filemtime( $f ) . ':' . (int) @filesize( $f );
			}
		}
		ksort( $out );
		return $out;
	}

	public static function folders( $dir ) {
		return array_map( 'basename', (array) glob( $dir . '/*', GLOB_ONLYDIR ) );
	}

	/** MD5 of the configuration files that intrusions usually touch. "-" when missing. */
	public static function config_files() {
		$root = self::core_path();
		$list = array(
			'.htaccess'            => $root . '.htaccess',
			'.user.ini'            => $root . '.user.ini',
			'php.ini'              => $root . 'php.ini',
			'wp-admin/.user.ini'   => $root . 'wp-admin/.user.ini',
			'wp-admin/php.ini'     => $root . 'wp-admin/php.ini',
			'wp-config.php'        => $root . 'wp-config.php',
			'wp-content/.htaccess' => self::content_path() . '/.htaccess',
			'uploads/.htaccess'    => self::uploads_path() . '/.htaccess',
		);
		if ( ! @is_file( $list['wp-config.php'] ) ) {
			$list['../wp-config.php'] = dirname( $root ) . '/wp-config.php';
		}
		$out = array();
		foreach ( $list as $label => $path ) {
			$c = @is_file( $path ) ? @file_get_contents( $path ) : false;
			if ( ! is_string( $c ) ) {
				$out[ $label ] = '-';
				continue;
			}
			/*
			 * Lines rewritten on their own: the version number of WP Rocket, and the token WP
			 * Toolkit (cPanel and Plesk) renews every day. Each pattern covers one whole line
			 * with a literal value, so no code can hide behind it.
			 */
			$c = preg_replace( '~^(Header set X-Powered-By "WP Rocket/)\d+(?:\.\d+){1,3}("\r?)$~m', '${1}V${2}', $c );
			$c = preg_replace( '~^[ \t]*define\([ \t]*([\'"])WP_TOOLKIT_API_TOKEN\1[ \t]*,[ \t]*([\'"])[A-Za-z0-9._-]+\2[ \t]*\)[ \t]*;[ \t]*\r?$~m', '', $c );

			$out[ $label ] = md5( (string) $c );
		}
		return $out;
	}

	/**
	 * Does this file contain code typical of a web shell? It only adds detail to a file
	 * already reported for being where it should not be: legitimate plugins use some of
	 * these too.
	 */
	public static function looks_like_shell( $path ) {
		$c = @file_get_contents( $path, false, null, 0, 262144 );
		if ( ! is_string( $c ) ) {
			return false;
		}
		$input = '\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b';
		$run   = '(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)';
		foreach (
			array(
				'/\b' . $run . '\s*\(\s*[^;]{0,80}' . $input . '/i',                                     // Runs what the request sends.
				'/\beval\s*\(\s*(?:\w+\s*\(\s*){0,4}(?:base64_decode|gzinflate|gzuncompress|str_rot13)\b/i', // Runs hidden code.
				'/' . $input . '\s*\[[^\]]{1,40}\]\s*\(/i',                                             // Calls a function named in the request.
				'/move_uploaded_file\s*\([^;]{0,120}\$_FILES/i',                                        // Uploader.
				'/[\'"][A-Za-z0-9+\/=]{4000,}[\'"]/',                                                   // Long encoded block.
			) as $re
		) {
			if ( preg_match( $re, $c ) ) {
				return true;
			}
		}
		return false;
	}

	/* ---------------------------------------------------------------------- */
	/* Server                                                                  */
	/* ---------------------------------------------------------------------- */

	/**
	 * Processes of the hosting user whose program lives outside the system (/tmp, the
	 * account's own folder...): usually a reverse shell. Reads /proc.
	 *
	 * @return array<int,string>|null Null when the server does not allow it.
	 */
	public static function processes() {
		if ( '/' !== DIRECTORY_SEPARATOR || ! @is_readable( '/proc/self/status' ) ) {
			return null;
		}
		$uid   = function_exists( 'posix_geteuid' ) ? posix_geteuid() : getmyuid();
		$roots = array( '/tmp', '/var/tmp', '/dev/shm', self::account_home(), self::core_path(), self::content_path(), self::uploads_path() );
		$roots = array_values( array_unique( array_map( 'trailingslashit', array_filter( $roots ) ) ) );
		/** Folders where a running program is suspicious: the temporary ones, the home of the account and the site. */
		$roots = array_diff( (array) apply_filters( 'openvault_secguard_process_roots', $roots ), array( '', '/' ) );
		$out   = array();
		foreach ( (array) glob( '/proc/[0-9]*', GLOB_ONLYDIR ) as $d ) {
			$st  = @stat( $d );
			$exe = $st && (int) $st['uid'] === (int) $uid && (int) basename( $d ) !== getmypid() ? (string) @readlink( $d . '/exe' ) : '';
			if ( '' === $exe ) {
				continue;
			}
			$cmd = trim( str_replace( "\0", ' ', (string) @file_get_contents( $d . '/cmdline' ) ) );
			$bad = (bool) preg_match( '#\.gs[kx]\b|gs-netcat|gsocket#i', $exe . ' ' . $cmd );
			foreach ( $roots as $r ) {
				$bad = $bad || 0 === strpos( $exe, $r );
			}
			if ( $bad ) {
				$out[ (int) basename( $d ) ] = $exe . ( '' !== $cmd ? ' [' . substr( $cmd, 0, 200 ) . ']' : '' );
			}
		}
		return $out;
	}

	/** The access log to read, or '' if none is readable. */
	public static function log_path() {
		$set = OpenVault_SecGuard_Monitor::settings()['access_log'];
		if ( 'off' === strtolower( $set ) || false !== strpos( $set, '://' ) ) { // A path on this server, never phar:// or a URL.
			return '';
		}
		$root = untrailingslashit( self::core_path() );
		$up   = dirname( $root );
		$dirs = array_unique( array_filter( array( $up, self::account_home() ) ) );
		$list = array( $root . '/logs/access.log.current', $up . '/logs/access.log.current', dirname( $up ) . '/logs/access.log.current' ); // IONOS.
		$host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		foreach ( array_unique( array( $host, preg_replace( '/^www\./', '', $host ) ) ) as $h ) {
			if ( preg_match( '/^[a-z0-9.-]+$/', $h ) && false === strpos( $h, '..' ) ) {
				// Plesk, addon domains: before the log of the main domain, which is another site.
				foreach ( $dirs as $d ) {
					array_push( $list, $d . '/logs/' . $h . '/access_ssl_log', $d . '/logs/' . $h . '/proxy_access_ssl_log' );
					array_push( $list, $d . '/access-logs/' . $h . '-ssl_log', $d . '/access-logs/' . $h ); // cPanel.
				}
			}
		}
		array_push( $list, $up . '/logs/access_ssl_log', $up . '/logs/proxy_access_ssl_log', $up . '/logs/access_log' );
		foreach ( '' !== $set ? array( $set ) : $list as $p ) {
			if ( @is_file( $p ) && @is_readable( $p ) && @filesize( $p ) > 0 ) {
				return $p;
			}
		}
		return '';
	}

	/** Does the URL carry a command or code? */
	private static function attack_query( $uri ) {
		foreach ( array( $uri, rawurldecode( $uri ) ) as $u ) {
			if ( preg_match( '#[?&](c|cmd)=(id|echo|curl|wget|uname|whoami|cat|ls|bash|sh)\b|[?&]php=|eval\(|base64_decode|\.gs[kx]\b|gs-netcat#i', $u ) ) {
				return true;
			}
		}
		return false;
	}

	/** URL path => folder for uploads, wp-content and the root, in that order. */
	private static function url_bases() {
		$up = wp_get_upload_dir();
		return array(
			array( untrailingslashit( (string) wp_parse_url( $up['baseurl'], PHP_URL_PATH ) ), $up['basedir'], 'uploads' ),
			array( untrailingslashit( (string) wp_parse_url( content_url(), PHP_URL_PATH ) ), self::content_path(), 'content' ),
			array( untrailingslashit( (string) wp_parse_url( site_url(), PHP_URL_PATH ) ), untrailingslashit( self::core_path() ), 'root' ),
		);
	}

	/**
	 * Is this a request to a web shell that is really there? True when the URL carries a
	 * command, or asks for a PHP file that should not exist and does. A 200 for a file that
	 * is not on disk was not answered by PHP: it is the anti-bot page of the server.
	 */
	public static function shell_request( $uri ) {
		if ( self::attack_query( $uri ) ) {
			return true;
		}
		$path = preg_replace( '#/{2,}#', '/', (string) wp_parse_url( rawurldecode( $uri ), PHP_URL_PATH ) );
		if ( '' === $path || false !== strpos( $path, "\0" ) || preg_match( '#(^|/)\.\.?(/|$)#', $path ) ) {
			return false;
		}
		foreach ( self::url_bases() as $b ) {
			if ( 0 !== strpos( $path, $b[0] . '/' ) ) {
				continue;
			}
			$rel = substr( $path, strlen( $b[0] ) + 1 );
			$cur = $b[1];
			foreach ( explode( '/', $rel ) as $i => $seg ) {
				$cur .= '/' . $seg;
				if ( ! self::is_php( $seg ) || ! @is_file( $cur ) ) {
					continue;
				}
				if ( 'uploads' === $b[2] ) {
					return ! self::inert_php( $cur ) && ! self::data_php( $cur );
				}
				return 0 === $i && ! self::allowed( $b[2], $seg );
			}
			return false;
		}
		return false;
	}

	/** Calls of known management tools, matched by IP and exact URL (never by user agent). */
	private static function known_request( $ip, $method, $uri ) {
		if ( 'POST' !== $method ) {
			return false;
		}
		$site = preg_quote( untrailingslashit( (string) wp_parse_url( site_url(), PHP_URL_PATH ) ), '#' );
		if ( in_array( $ip, array( '54.191.137.17', '54.191.137.0' ), true ) ) { // ManageWP; some hosts hide the last octet.
			return (bool) preg_match( '#^' . $site . '/cloner\.php\?nocache&gddebug=1&key=[a-z0-9]{32}$#D', $uri );
		}
		return '82.165.226.0' === $ip // Installatron, the updater of the IONOS panel.
			&& (bool) preg_match( '#^' . $site . '/(deleteme\.[a-z]{2,3}[0-9a-f]{32,34}\.php(\?n=\d{1,3}&m=\d{1,3})?|it-api\.php)$#D', $uri );
	}

	/**
	 * Requests to web shells answered with 200 since $since.
	 *
	 * @return array<string,string>
	 */
	public static function log_hits( $path, $since ) {
		$hits = array();
		$h    = '' !== $path ? @fopen( $path, 'rb' ) : false;
		if ( ! $h ) {
			return $hits;
		}
		$size = (int) @filesize( $path );
		if ( $size > self::LOG_TAIL ) {
			fseek( $h, $size - self::LOG_TAIL );
			fgets( $h ); // Half a line.
		}
		while ( count( $hits ) < 30 && false !== ( $l = fgets( $h ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition
			if ( ! preg_match( '#[?&](c|cmd|php)=|eval|base64|\.gs|gs-netcat|\.ph|\.inc#i', $l )
				|| ! preg_match( '#\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "(\S+) (\S+)[^"]*" 200\b#', $l, $m ) ) {
				continue;
			}
			$dt = DateTime::createFromFormat( 'd/M/Y:H:i:s O', $m[1] );
			if ( $dt && $dt->getTimestamp() >= $since && self::shell_request( $m[3] ) && ! self::known_request( (string) strtok( $l, ' ' ), $m[2], $m[3] ) ) {
				$hits[ md5( $l ) ] = substr( trim( $l ), 0, 300 );
			}
		}
		fclose( $h );
		return $hits;
	}

	/* ---------------------------------------------------------------------- */
	/* Fatal errors                                                            */
	/* ---------------------------------------------------------------------- */

	/** Does a fatal error come from code that should not exist? */
	public static function fatal_suspicious( $file, $message ) {
		$file = wp_normalize_path( (string) $file );
		// Plugins whose job is to run code typed by the administrator.
		if ( preg_match( '#/(code-snippets|insert-headers-and-footers|wpcode-premium|woody-ad-snippets|novamira)/#', $file . ' ' . $message ) ) {
			return false;
		}
		if ( false !== strpos( $file, "eval()'d code" ) || preg_match( '#^(/tmp/|/var/tmp/|/dev/shm/)#', $file ) ) {
			return true;
		}
		if ( 0 === strpos( $file, self::uploads_path() . '/' ) ) {
			return true;
		}
		if ( dirname( $file ) === self::content_path() ) {
			return ! self::allowed( 'content', basename( $file ) );
		}
		return dirname( $file ) === untrailingslashit( self::core_path() ) && ! self::allowed( 'root', basename( $file ) );
	}
}
