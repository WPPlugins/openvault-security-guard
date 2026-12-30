=== OpenVault Security Guard ===
Contributors: openvault
Tags: security, intrusion, malware, administrator, alerts
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Emails you when someone gets into your WordPress: new administrators, web shells, altered core files. Can also lock the administrator role.

== Description ==

Most intrusions are found weeks later, when the site already shows spam. Security Guard looks for the marks an intruder leaves and sends you an email with what happened, when, and what to do.

It warns you about:

* **New administrators**, also the ones inserted straight into the database, which WordPress never announces. The list is read from the database every 5 minutes.
* **PHP files where there should be none**: in the root, in wp-content and in uploads, including code hidden in icons and hidden files.
* **WordPress core files** that were modified, and unknown PHP files inside wp-admin and wp-includes. Off until you allow the request to WordPress.org it needs.
* **New must-use plugins** and new plugin and theme folders.
* **Changes in configuration files** such as .htaccess and wp-config.php.
* **Programs running** from the folders of the site or of the hosting account, or from /tmp, when the hosting allows it to be seen.
* **Requests to web shells** in the access log, when it can be read (cPanel, Plesk and IONOS are found automatically).
* **Critical changes in WordPress**: roles, administrator emails, application passwords, administrators logging in from a new network, site address and default role.

**Lock administrators.** Tick who can be an administrator. Anyone else with that role loses the dangerous permissions on every request, even if the role was written straight into the database.

The first email lists the current administrators and any PHP file that was already in an unusual place, so you can check them once.

= What it does not do =

* It is not a firewall: it does not block attacks. It tells you when one has worked.
* It does not clean an infected site or replace your backups and updates.
* It does not look inside the folders of plugins and themes that were already installed.
* An intruder with full control of the files or the database can also turn off any plugin, or its lock, this one included. If it is deactivated from the dashboard, you get an email. If its folder is deleted, you do not.

== Installation ==

1. Upload the plugin and activate it.
2. Open *OpenVault > Security Guard* and check the address that receives the alerts. Use one outside the domain of the site.
3. Press *Send a test email* and make sure it arrives.
4. Choose whether to check the WordPress core files too, which needs the official checksums from WordPress.org.
5. Check the administrators and files listed in the first email.

== Frequently Asked Questions ==

= How soon does it tell me? =

At once for what goes through WordPress. Administrators and loose files are checked every 5 minutes, and the rest every hour (core files, once a day). The checks run with the visits to the site: with no visits, or with every page served from a cache, add a real cron job for wp-cron.php.

= I made the change myself =

Open *OpenVault > Security Guard* and press *Accept the current state*. Alarms are repeated every 6 hours until they are solved or accepted.

= I locked myself out =

Add this line to wp-config.php: `define( 'OPENVAULT_SECGUARD_ADMIN_LOCK', false );`

= Does it slow down the site? =

The quick check runs at the end of one request every 5 minutes. The heavier ones run in WP-Cron, with a time limit.

= Does it send my data anywhere? =

Not to us. The only external request goes to WordPress.org, and only if you allow it: see *External services* below. Alerts are sent by your own site to the address you choose.

= Does it work on multisite? =

It watches from the main site of the network. It has not been tested on large networks.

== External services ==

This plugin connects to the WordPress.org API (api.wordpress.org) to get the official checksums of the WordPress core files, which it needs to tell whether one of them was modified.

This is off by default. Nothing is requested until an administrator presses *Allow and check now*, or ticks the option, in *OpenVault > Security Guard*. It can be turned off again there, and everything else works without it.

Once allowed, it is asked once for each version of WordPress, and again an hour later if it fails. It sends the version and the language of WordPress and, like every request WordPress makes, the address of the site in the user agent. No data about users or visitors is sent.

The service is provided by WordPress.org and is the same one WordPress uses for its own updates: [about WordPress.org](https://wordpress.org/about/), [privacy policy](https://wordpress.org/about/privacy/).

== Privacy ==

* It stores in your own database the networks (part of the IP address) from which each administrator has logged in, 30 at most per user, to tell you about new ones.
* It reads the access log of the site, when it can, to look for requests to web shells. It does not copy it.
* The alerts it emails to the address you choose can include logins, email addresses, IP addresses and the line of the access log.
* Deleting the plugin deletes everything it stored.

It adds a suggested text to *Settings > Privacy > Policy guide*.

== Screenshots ==

1. Open alarms, with what was found and when, and what is being checked.
2. Settings and the list of users who can be administrators.

== Changelog ==

= 1.0.2 =
* The check of the WordPress core files, which asks WordPress.org for the official checksums, is off until an administrator allows it.
* The home folder of the hosting account is taken from the system instead of guessed from the folder of WordPress.

= 1.0.1 =
* No more false alarms with the data files that Sucuri and All-In-One Security keep in uploads.
* The styles of the settings screen are loaded as a file.
* The access log setting only accepts paths on the server.
* Suggested text for the privacy policy, and external services described in the readme.

= 1.0.0 =
* First version.
