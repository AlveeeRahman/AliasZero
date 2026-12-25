<?php
/**
 * Plugin Name:       AliasZero Contact
 * Description:       A contact form that sends through AliasZero, so you answer visitors from your support address and they never see your own mailbox. Can also send Contact Form 7, WPForms and Gravity Forms forms.
 * Version:           2.2.1
 * Requires at least: 6.2
 * Requires PHP:      8.1
 * License:           MIT
 * Text Domain:       aliaszero-contact
 */

if (!defined('ABSPATH')) {
    exit;
}

// The plugin zip carries the PHP client in lib/. In the AliasZero repo it
// loads the client from clients/php.
$aliaszero_autoload = is_file(__DIR__ . '/lib/aliaszero/autoload.php')
    ? __DIR__ . '/lib/aliaszero/autoload.php'
    : __DIR__ . '/../../../clients/php/src/autoload.php';
require_once $aliaszero_autoload;
require_once __DIR__ . '/includes/class-aliaszero-contact.php';

AliasZero_Contact::boot(__FILE__);
