=== Patchova – Update Review & Takeover Alerts ===
Contributors: amin0007
Tags: security, plugin updates, supply chain, malware, backdoor
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Reviews every plugin update before it installs, and holds backdoored or suspicious updates until you approve them.

== Description ==

Most security plugins scan your site after an update has installed. By then, a backdoored update is already running.

Patchova works before the install. When WordPress downloads a plugin update, it compares the new version with the copy on your site and looks at what the update adds. If the update looks dangerous, nothing is installed until an administrator has looked at it, including automatic updates.

This matters because plugins get bought, and developer accounts get stolen. In 2024 attackers pushed malicious updates to Social Warfare and four other plugins using a stolen password. In 2025 someone bought a portfolio of more than 30 plugins and shipped a backdoor to all of them, hidden behind a changelog that said "Check compatibility with WordPress". In 2026 a premium plugin vendor's build system was compromised and backdoored updates went out through its official licensed update server.

= What it checks in every update =

* Code that runs shell commands, builds code from strings (eval), or calls a function whose name comes from another server
* Data from the internet or a visitor being unserialized, a classic backdoor entry point
* New code that creates administrator accounts, writes users straight into the database, or logs in as a fixed user
* New connections to servers the plugin never used before, especially raw IP addresses
* PHP hidden inside images, unusual PHP file extensions, and .htaccess tricks that make files run as PHP
* Encoded blobs that decode to code
* PHP and server settings files too large or too complex to check, so padding one can't hide code from the review
* Loaders that download other plugins or delete themselves after running
* Reading wp-config.php alongside a direct database connection
* A changelog that only claims "compatibility" while the code gains new powers

It only reports what the update adds. A plugin that has always made network calls is not flagged for them again.

= Ownership changes =

* Optional, off by default: once a day, checks who owns each WordPress.org plugin on your site, and alerts you when the owner changes, new contributors are added, or a plugin is closed.
* Checks each update for a new author, author website, plugin homepage, donate link or contributor list. This also works for premium plugins.
* When a change of hands and new phone-home code arrive in the same update, you get one clear "possible takeover" warning. Most ownership changes are legitimate, so it tells you what to check rather than assuming the worst.

= Plugin uploads =

Zip files uploaded through Plugins > Add New are checked too. Pirated ("nulled") premium plugins are a common way malware gets onto sites. Uploads that contain clear signs of malware, such as PHP hidden in images or markers from pirated-plugin sites, are not installed.

= Clear, not noisy =

Every finding is explained in plain English with the file, the line and a side-by-side view of the code that changed. Updates are sorted into "on hold", "worth a look" and "nothing risky". Only high-risk updates are held by default. The rules were tested against more than 80 real updates of 42 popular plugins, including WooCommerce, Yoast SEO, Elementor and Jetpack, to keep false alarms rare.

= Works with your other security plugins =

Patchova does one job: deciding whether an update is safe to install. It has no firewall and no full-site scans, so it is light and works alongside Wordfence, Sucuri, Solid Security and others.

== Installation ==

1. Install and activate the plugin from Plugins > Add New, or upload the zip.
2. That's it. From now on every plugin update is reviewed before it installs. Patchova needs the PHP zip extension, which almost all hosts enable; if yours does not, it tells you on the Plugins screen.
3. Optional: go to Plugins > Patchova > Settings to choose who receives alerts, whether "worth a look" updates should also be held, which plugins you trust, and whether to turn on the daily ownership check (off by default, as it contacts WordPress.org).

== Frequently Asked Questions ==

= Does a held update mean the plugin is malicious? =

No. It means the update adds something powerful or unusual enough that a person should look before it runs on your site. Open the review, read the findings and the code, and click "I trust this update, allow it" if it is fine.

= Does it change how WordPress updates plugins? =

No. It never changes where updates come from or which version is offered. It reviews the package WordPress has already downloaded and either lets the normal installation continue or stops it. It does not change your auto-update settings.

= What happens to automatic updates? =

They are reviewed the same way. If an automatic update is held, nothing is installed and you get an email with a link to the review.

= Does it work with premium plugins? =

Yes, as long as the premium plugin uses the normal WordPress updater, which most do. Ownership checks against WordPress.org only apply to plugins listed there, but author and contributor changes inside the update are checked for every plugin.

= What if a review fails? =

A problem with the update package itself, such as a damaged zip file, holds the update. If the review fails for another reason, the update installs as normal and the review is marked as failed, so a broken review never stops a security fix. Developers can block unreviewed updates with the `patchova_block_on_error` filter.

= I trust a plugin completely. Can I skip the holds? =

Yes. Add it to Trusted plugins in Settings. Its risky updates are then shown but not held, except when the plugin changes owner, because your trust is in the current developer, not whoever buys the plugin next.

= Will it slow down my site? =

No. It does nothing for visitors. Reviews run only when an update or upload is installed and usually take a second or two. Very large plugins such as WooCommerce can take longer on slow hosting.

= Is it allowed to hold updates? =

Yes. Patchova never changes where updates come from, never serves updates itself and never changes your auto-update settings. It only decides, with you in control, whether a package WordPress has already downloaded should be installed. You can approve any held update with one click, or deactivate Patchova at any time.

= Where is the source code? =

The compiled admin screen in `build/` is generated from the readable source in `src/` using the official WordPress build tool. To rebuild it: run `npm install` and then `npm run build` in the plugin folder. All PHP is unminified.

= What gets removed when I delete the plugin? =

Everything it stored: reviews, ownership history, settings and its daily check.

== External services ==

This plugin can connect to WordPress.org, the same service WordPress itself uses for plugin updates. This is off by default and only happens after you turn on "Ownership checks" in the plugin's settings.

* What: when turned on, once a day it asks the public plugin directory API who maintains each installed plugin: https://wordpress.org/plugins/wp-json/wp/v2/plugin?slug=PLUGIN-SLUG
* What is sent: only the public slug of each installed plugin. No site address, user data or visitor data is sent.
* Why: to warn you when a plugin changes owner, which is how several supply-chain attacks started.
* How to turn it on or off: Plugins > Patchova > Settings > Ownership checks. It is off until you turn it on.
* WordPress.org privacy policy: https://wordpress.org/about/privacy/

When you click "Review changes" on a pending update, Patchova downloads the same update package WordPress would download to install it, from the address WordPress provided. Nothing else is downloaded.

== Screenshots ==

1. A possible takeover: the plugin changed hands and the same update adds code that sends data to a new server.
2. A backdoored update on hold, with the exact code that was added.
3. Badges on the Plugins screen show which updates were reviewed and which are on hold.
4. A pirated plugin upload blocked because it hides PHP code inside an image.
5. Every update and review in one place.
6. Settings: alert recipients, how strict to be, and trusted plugins.

== Changelog ==

= 1.0.0 =
* First public release: reviews plugin updates and uploads before they install, holds risky ones, watches plugin ownership, explains every finding with the code that changed.

== Upgrade Notice ==

= 1.0.0 =
First public release.
