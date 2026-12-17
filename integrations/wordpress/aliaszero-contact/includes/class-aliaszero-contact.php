<?php

use AliasZero\AliasZeroException;
use AliasZero\Client;
use AliasZero\Contact;
use AliasZero\ContactEndpoint;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Settings, the [aliaszero_contact] shortcode, the REST route the form posts
 * to, and the optional Contact Form 7, WPForms and Gravity Forms hooks.
 *
 * The secret: define ALIASZERO_SECRET in wp-config.php. The settings page
 * can hold it too, but wp-config.php keeps it out of the database and out of
 * database backups.
 */
final class AliasZero_Contact
{
    public const OPTION = 'aliaszero_contact';
    public const NONCE = 'aliaszero_contact';
    public const REST_NS = 'aliaszero/v1';
    // Posts per visitor address in the window below. Add a captcha too.
    public const RATE_LIMIT = 5;
    public const RATE_WINDOW = 600;

    private static string $file = '';

    /**
     * For the plugin's own tests only: a transport the client uses instead of
     * HTTP. Null on a real site.
     *
     * @var null|callable(string,string,array,string):array
     */
    public static $transport = null;

    /** @var array<int,bool> WPForms form ids AliasZero took in this request. */
    private static array $wpforms_taken = [];

    /** @var array<string,bool> Gravity Forms entry ids AliasZero took in this request. */
    private static array $gf_taken = [];

    public static function boot(string $file): void
    {
        self::$file = $file;
        add_action('init', [self::class, 'register_shortcode']);
        add_action('rest_api_init', [self::class, 'register_route']);
        add_action('admin_menu', [self::class, 'admin_menu']);
        add_action('admin_init', [self::class, 'register_settings']);
        add_filter('wpcf7_skip_mail', [self::class, 'cf7_skip_mail'], 10, 2);
        // WPForms. Sources for each hook are next to the functions below.
        add_action('wpforms_process_entry_save', [self::class, 'wpforms_entry_save'], 10, 4);
        add_filter('wpforms_entry_email_process', [self::class, 'wpforms_email_process'], 10, 5);
        // Gravity Forms.
        add_action('gform_entry_created', [self::class, 'gf_entry_created'], 10, 2);
        add_filter('gform_disable_notification', [self::class, 'gf_disable_notification'], 10, 4);
    }

    /** @return array{endpoint:string,support_address:string,secret:string,default_subject:string,cf7:string,wpforms:string,gravityforms:string} */
    public static function settings(): array
    {
        $o = get_option(self::OPTION, []);
        $o = is_array($o) ? $o : [];
        return [
            'endpoint' => (string) ($o['endpoint'] ?? 'http://127.0.0.1:8090/inbound'),
            'support_address' => (string) ($o['support_address'] ?? ''),
            'secret' => (string) ($o['secret'] ?? ''),
            'default_subject' => (string) ($o['default_subject'] ?? 'Contact form'),
            // off, or replace: send Contact Form 7 forms through AliasZero and
            // skip the form's own mail only when AliasZero took it.
            'cf7' => (string) ($o['cf7'] ?? 'off'),
            // The same two values for WPForms and Gravity Forms.
            'wpforms' => (string) ($o['wpforms'] ?? 'off'),
            'gravityforms' => (string) ($o['gravityforms'] ?? 'off'),
        ];
    }

    private static function secret(): string
    {
        if (defined('ALIASZERO_SECRET') && is_string(constant('ALIASZERO_SECRET'))) {
            return (string) constant('ALIASZERO_SECRET');
        }
        return self::settings()['secret'];
    }

    /** The client, or null when the settings are not complete. */
    public static function client(): ?Client
    {
        $s = self::settings();
        if ($s['endpoint'] === '' || $s['support_address'] === '' || strlen(self::secret()) < 32) {
            return null;
        }
        try {
            return new Client($s['endpoint'], self::secret(), $s['support_address'], self::$transport);
        } catch (\InvalidArgumentException) {
            return null;
        }
    }

    private static function visitor_key(): string
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        return 'aliaszero_rl_' . substr(hash_hmac('sha256', $ip, wp_salt('nonce')), 0, 32);
    }

    /** Counts one post for this visitor. False when over the limit. */
    private static function rate_ok(): bool
    {
        $key = self::visitor_key();
        $n = (int) get_transient($key);
        if ($n >= (int) apply_filters('aliaszero_rate_limit', self::RATE_LIMIT)) {
            return false;
        }
        set_transient($key, $n + 1, self::RATE_WINDOW);
        return true;
    }

    // ---- REST route --------------------------------------------------------

    public static function register_route(): void
    {
        register_rest_route(self::REST_NS, '/contact', [
            'methods' => 'POST',
            'callback' => [self::class, 'rest_contact'],
            // Anyone may post a contact form. The nonce, the honeypot and the
            // rate limit below are the checks.
            'permission_callback' => '__return_true',
        ]);
    }

    /** @param WP_REST_Request $request */
    public static function rest_contact($request)
    {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            $params = $request->get_body_params();
        }
        $params = is_array($params) ? $params : [];
        $nonce = isset($params['_wpnonce']) ? (string) $params['_wpnonce'] : '';
        if (!wp_verify_nonce($nonce, self::NONCE)) {
            return new WP_REST_Response(['ok' => false, 'error' => __('This form has expired. Please reload the page and try again.', 'aliaszero-contact')], 403);
        }
        if (!self::rate_ok()) {
            return new WP_REST_Response(['ok' => false, 'error' => __('Too many messages. Please try again later.', 'aliaszero-contact')], 429);
        }
        $client = self::client();
        if ($client === null) {
            return new WP_REST_Response(['ok' => false, 'error' => ContactEndpoint::UNAVAILABLE], 502);
        }
        unset($params['_wpnonce']);
        if (!isset($params['fields']) || !is_array($params['fields'])) {
            unset($params['fields']);
        }
        $endpoint = new ContactEndpoint($client, [], 65536, self::settings()['default_subject'], static function (array $body, ?\Throwable $err): void {
            if ($err !== null && !($err instanceof \AliasZero\ValidationException)) {
                error_log('AliasZero contact form: ' . $err->getMessage());
            }
        });
        $r = $endpoint->submit(Contact::fromArray($params));
        return new WP_REST_Response($r['body'], $r['status']);
    }

    // ---- shortcode --------------------------------------------------------

    public static function register_shortcode(): void
    {
        add_shortcode('aliaszero_contact', [self::class, 'shortcode']);
    }

    /** @param array<string,string>|string $atts */
    public static function shortcode($atts = []): string
    {
        $atts = shortcode_atts(['subject' => 'yes', 'button' => __('Send', 'aliaszero-contact')], is_array($atts) ? $atts : [], 'aliaszero_contact');
        $id = 'aliaszero-' . wp_generate_password(8, false);
        $url = esc_url(rest_url(self::REST_NS . '/contact'));
        $nonce = esc_attr(wp_create_nonce(self::NONCE));
        $field = static fn (string $name, string $label, string $type = 'text', bool $required = true): string => sprintf(
            '<p><label for="%1$s-%2$s">%3$s</label><br><%4$s id="%1$s-%2$s" name="%2$s"%5$s%6$s></%4$s><span class="aliaszero-error" data-for="%2$s" role="alert"></span></p>',
            esc_attr($id), esc_attr($name), esc_html($label),
            $type === 'textarea' ? 'textarea' : 'input',
            $type === 'textarea' ? ' rows="6" maxlength="20000"' : ' type="' . esc_attr($type) . '" maxlength="' . ($name === 'email' ? 254 : ($name === 'subject' ? 200 : 100)) . '"',
            $required ? ' required' : ''
        );
        $html = '<form id="' . esc_attr($id) . '" class="aliaszero-contact" method="post" action="' . $url . '" novalidate>';
        $html .= $field('name', __('Your name', 'aliaszero-contact'));
        $html .= $field('email', __('Your email', 'aliaszero-contact'), 'email');
        if ($atts['subject'] !== 'no') {
            $html .= $field('subject', __('Subject', 'aliaszero-contact'), 'text', false);
        }
        $html .= $field('message', __('Message', 'aliaszero-contact'), 'textarea');
        // Honeypot: hidden from people, filled in by many bots.
        $html .= '<p style="position:absolute;left:-10000px" aria-hidden="true"><label>Website <input name="website" tabindex="-1" autocomplete="off"></label></p>';
        $html .= '<input type="hidden" name="_wpnonce" value="' . $nonce . '">';
        $html .= '<p><button type="submit">' . esc_html($atts['button']) . '</button></p>';
        $html .= '<p class="aliaszero-status" role="status" aria-live="polite"></p></form>';
        // A signed-in visitor's nonce only checks out when WordPress sees the
        // X-WP-Nonce header too, so the script sends it.
        $html .= '<script>(function(){var f=document.getElementById(' . wp_json_encode($id) . ');if(!f)return;'
            . 'f.addEventListener("submit",function(e){e.preventDefault();var d={},s=f.querySelector(".aliaszero-status"),b=f.querySelector("button");'
            . 'new FormData(f).forEach(function(v,k){d[k]=v});f.querySelectorAll(".aliaszero-error").forEach(function(x){x.textContent=""});'
            . 'b.disabled=true;s.textContent=' . wp_json_encode(__('Sending…', 'aliaszero-contact')) . ';'
            . 'fetch(f.action,{method:"POST",headers:{"Content-Type":"application/json","X-WP-Nonce":' . wp_json_encode(wp_create_nonce('wp_rest')) . '},body:JSON.stringify(d),credentials:"same-origin"})'
            . '.then(function(r){return r.json()}).then(function(r){b.disabled=false;if(r.ok){f.reset();s.textContent=' . wp_json_encode(__('Thanks, your message is on its way.', 'aliaszero-contact')) . ';return}'
            . 'if(r.errors){s.textContent="";Object.keys(r.errors).forEach(function(k){var x=f.querySelector(\'[data-for="\'+k+\'"]\');if(x)x.textContent=r.errors[k];else s.textContent=r.errors[k]})}else{s.textContent=r.error||""}})'
            . '.catch(function(){b.disabled=false;s.textContent=' . wp_json_encode(ContactEndpoint::UNAVAILABLE) . '})})})();</script>';
        return $html;
    }

    // ---- Contact Form 7 ---------------------------------------------------

    /**
     * Sends a Contact Form 7 form through AliasZero. When AliasZero takes it,
     * the form's own mail is skipped, so the owner gets one copy. When
     * AliasZero can't take it, the form's own mail goes out as before, so no
     * message is lost.
     *
     * @param bool $skip
     * @param mixed $form WPCF7_ContactForm
     */
    public static function cf7_skip_mail($skip, $form = null)
    {
        if ($skip || self::settings()['cf7'] !== 'replace' || !class_exists('WPCF7_Submission')) {
            return $skip;
        }
        $submission = WPCF7_Submission::get_instance();
        $posted = $submission ? (array) $submission->get_posted_data() : [];
        $client = self::client();
        if ($client === null || $posted === []) {
            return $skip;
        }
        $contact = self::cf7_contact($posted, $form);
        try {
            $r = $client->submitContact($contact, '', self::settings()['default_subject']);
            return $r['status'] !== 'ignored' ? true : $skip;
        } catch (\AliasZero\ValidationException | AliasZeroException $e) {
            error_log('AliasZero Contact Form 7: ' . $e->getMessage() . ', the form sends its own mail instead');
            return $skip;
        }
    }

    /**
     * Maps Contact Form 7's posted data to a Contact. The default tags are
     * your-name, your-email, your-subject and your-message. Change the map
     * with the aliaszero_cf7_fields filter. Every other field goes under the
     * message as an extra field.
     *
     * @param array<string,mixed> $posted
     */
    public static function cf7_contact(array $posted, $form = null): Contact
    {
        $map = (array) apply_filters('aliaszero_cf7_fields', [
            'name' => 'your-name',
            'email' => 'your-email',
            'subject' => 'your-subject',
            'message' => 'your-message',
        ], $form);
        $str = static fn ($v): string => is_array($v) ? implode(', ', array_map('strval', $v)) : (string) $v;
        $take = static fn (string $k): string => isset($map[$k], $posted[$map[$k]]) ? $str($posted[$map[$k]]) : '';
        $extra = [];
        foreach ($posted as $k => $v) {
            $k = (string) $k;
            if ($k === '' || $k[0] === '_' || in_array($k, $map, true) || count($extra) >= Contact::LIMITS['fields']) {
                continue;
            }
            $extra[$k] = $str($v);
        }
        $subject = $take('subject');
        if ($subject === '' && is_object($form) && method_exists($form, 'title')) {
            $subject = (string) $form->title();
        }
        return new Contact($take('name'), $take('email'), $subject, $take('message'), $extra);
    }

    /**
     * Submits one form plugin's message. True when AliasZero took it, false
     * when it could not, so the form plugin's own mail goes out instead.
     */
    private static function submit_or_fall_back(Contact $contact, string $who): bool
    {
        $client = self::client();
        if ($client === null) {
            return false;
        }
        try {
            $r = $client->submitContact($contact, '', self::settings()['default_subject']);
            return $r['status'] !== 'ignored';
        } catch (\AliasZero\ValidationException | AliasZeroException $e) {
            error_log('AliasZero ' . $who . ': ' . $e->getMessage() . ', the form sends its own mail instead');
            return false;
        }
    }

    /**
     * Builds a Contact from a list of [label, type, value] rows. The first
     * field of each type fills name, email and message, a field labelled
     * Subject fills the subject, and the rest go under the message.
     *
     * @param list<array{0:string,1:string,2:string}> $rows
     * @param array{name?:string,email?:string,subject?:string,message?:string} $byLabel labels that override the type rule
     */
    private static function contact_from_rows(array $rows, string $title, array $byLabel): Contact
    {
        $pick = ['name' => null, 'email' => null, 'subject' => null, 'message' => null];
        $norm = static fn (string $s): string => strtolower(trim($s));
        foreach (['name', 'email', 'subject', 'message'] as $k) {
            if (isset($byLabel[$k]) && $byLabel[$k] !== '') {
                foreach ($rows as $i => $r) {
                    if ($norm($r[0]) === $norm($byLabel[$k])) {
                        $pick[$k] = $i;
                        break;
                    }
                }
            }
        }
        $byType = ['name' => 'name', 'email' => 'email', 'message' => 'textarea'];
        foreach ($byType as $k => $type) {
            if ($pick[$k] !== null) {
                continue;
            }
            foreach ($rows as $i => $r) {
                if ($r[1] === $type && !in_array($i, $pick, true)) {
                    $pick[$k] = $i;
                    break;
                }
            }
        }
        if ($pick['subject'] === null) {
            foreach ($rows as $i => $r) {
                if ($norm($r[0]) === 'subject' && !in_array($i, $pick, true)) {
                    $pick['subject'] = $i;
                    break;
                }
            }
        }
        $take = static fn (string $k): string => $pick[$k] === null ? '' : $rows[$pick[$k]][2];
        $extra = [];
        foreach ($rows as $i => $r) {
            if (in_array($i, $pick, true) || $r[2] === '' || count($extra) >= Contact::LIMITS['fields']) {
                continue;
            }
            $label = $r[0] !== '' ? $r[0] : 'Field ' . ($i + 1);
            $n = 2;
            $key = $label;
            while (isset($extra[$key])) {
                $key = $label . ' ' . $n++;
            }
            $extra[$key] = $r[2];
        }
        $subject = $take('subject');
        return new Contact($take('name'), $take('email'), $subject !== '' ? $subject : $title, $take('message'), $extra);
    }

    // ---- WPForms ----------------------------------------------------------
    //
    // WPForms can send its notifications from a background task, so a
    // flag set during the submission can't reach the send itself. Both hooks
    // below run in the submission request, before any notification is queued:
    //
    // - wpforms_process_entry_save (action): fields, entry, form id, form
    //   data. "The confirmation event and notification email are triggered
    //   after this hook has run."
    //   https://wpforms.com/developers/wpforms_process_entry_save/
    // - wpforms_entry_email_process (filter): return false to skip one
    //   notification. Applied once per notification in
    //   WPForms_Process::entry_email() in includes/class-process.php, since
    //   WPForms 1.0.0. It has no page on wpforms.com.
    //
    // Not used: wpforms_process_complete runs after the notifications
    // (https://wpforms.com/developers/wpforms_process_complete/), and
    // wpforms_disable_all_emails is read when the mail is sent, which can be the
    // background task (https://wpforms.com/developers/wpforms_disable_all_emails/,
    // https://wpforms.com/developers/wpforms_tasks_entry_emails_trigger_send_same_process/).

    /**
     * Sends a WPForms entry through AliasZero in replace mode.
     *
     * @param array<int|string,array<string,mixed>> $fields
     * @param mixed $entry
     * @param int|string $form_id
     * @param array<string,mixed> $form_data
     */
    public static function wpforms_entry_save($fields, $entry = [], $form_id = 0, $form_data = []): void
    {
        if (self::settings()['wpforms'] !== 'replace' || !is_array($fields) || $fields === []) {
            return;
        }
        $contact = self::wpforms_contact($fields, is_array($form_data) ? $form_data : []);
        if (self::submit_or_fall_back($contact, 'WPForms')) {
            self::$wpforms_taken[(int) $form_id] = true;
        }
    }

    /**
     * Skips WPForms' own notification to the site owner when AliasZero took
     * the message. A notification sent to an address from the form itself,
     * such as a confirmation to the visitor, still goes out.
     *
     * @param bool $send
     * @param mixed $fields
     * @param array<string,mixed> $form_data
     * @param int|string $notification_id
     * @param string $context
     */
    public static function wpforms_email_process($send, $fields = [], $form_data = [], $notification_id = 0, $context = '')
    {
        $form_id = is_array($form_data) && isset($form_data['id']) ? (int) $form_data['id'] : 0;
        if (!$send || self::settings()['wpforms'] !== 'replace' || empty(self::$wpforms_taken[$form_id])) {
            return $send;
        }
        $to = (string) ($form_data['settings']['notifications'][$notification_id]['email'] ?? '');
        return str_contains($to, '{field_id=') ? $send : false;
    }

    /**
     * Maps WPForms fields to a Contact. Each field has name (its label),
     * value and type. Change the labels it looks for with the
     * aliaszero_wpforms_fields filter, for example
     * ['subject' => 'Topic', 'message' => 'Details'].
     *
     * @param array<int|string,array<string,mixed>> $fields
     * @param array<string,mixed> $form_data
     */
    public static function wpforms_contact(array $fields, array $form_data = []): Contact
    {
        $rows = [];
        foreach ($fields as $f) {
            if (!is_array($f)) {
                continue;
            }
            $v = $f['value'] ?? '';
            $rows[] = [(string) ($f['name'] ?? ''), (string) ($f['type'] ?? ''), trim(is_array($v) ? implode(', ', array_map('strval', $v)) : (string) $v)];
        }
        $byLabel = (array) apply_filters('aliaszero_wpforms_fields', [], $form_data);
        $title = (string) ($form_data['settings']['form_title'] ?? '');
        return self::contact_from_rows($rows, $title, $byLabel);
    }

    // ---- Gravity Forms ----------------------------------------------------
    //
    // - gform_entry_created (action): entry and form. It "fires after the
    //   lead has been created, but before the post has been created,
    //   notifications have been sent".
    //   https://docs.gravityforms.com/gform_entry_created/
    // - gform_disable_notification (filter): return true to skip one
    //   notification. Called in GFAPI::send_notifications().
    //   https://docs.gravityforms.com/gform_disable_notification/
    //
    // Not used: gform_after_submission runs "after form validation,
    // notification, and entry creation", too late to skip the mail.
    // https://docs.gravityforms.com/gform_after_submission/
    // Field values: https://docs.gravityforms.com/entry-object/ and
    // GF_Field::get_value_export(), https://docs.gravityforms.com/gf_field/

    /**
     * Sends a Gravity Forms entry through AliasZero in replace mode. Entries
     * Gravity Forms marked as spam are left alone.
     *
     * @param array<string,mixed> $entry
     * @param array<string,mixed> $form
     */
    public static function gf_entry_created($entry, $form = []): void
    {
        if (self::settings()['gravityforms'] !== 'replace' || !is_array($entry) || !is_array($form)) {
            return;
        }
        if (($entry['status'] ?? '') === 'spam') {
            return;
        }
        if (self::submit_or_fall_back(self::gf_contact($entry, $form), 'Gravity Forms')) {
            $id = (string) ($entry['id'] ?? '');
            self::$gf_taken[$id] = true;
            // Kept on the entry too, for notifications an add-on sends later.
            if ($id !== '' && function_exists('gform_update_meta')) {
                gform_update_meta((int) $id, 'aliaszero', 'sent');
            }
        }
    }

    /**
     * Skips Gravity Forms' own submission notification to the site owner
     * when AliasZero took the entry. A notification sent to a form field,
     * such as a confirmation to the visitor, and notifications for other
     * events, such as payments, still go out.
     *
     * @param bool $disabled
     * @param array<string,mixed> $notification
     * @param mixed $form
     * @param array<string,mixed> $entry
     */
    public static function gf_disable_notification($disabled, $notification = [], $form = [], $entry = [])
    {
        if ($disabled || self::settings()['gravityforms'] !== 'replace' || !is_array($notification) || !is_array($entry)) {
            return $disabled;
        }
        $id = (string) ($entry['id'] ?? '');
        $taken = !empty(self::$gf_taken[$id])
            || ($id !== '' && function_exists('gform_get_meta') && gform_get_meta((int) $id, 'aliaszero') === 'sent');
        if (!$taken) {
            return $disabled;
        }
        if (($notification['event'] ?? 'form_submission') !== 'form_submission' || ($notification['toType'] ?? 'email') === 'field') {
            return $disabled;
        }
        return true;
    }

    /**
     * Maps a Gravity Forms entry to a Contact. Values are keyed by field id,
     * and a Name field keeps its parts under input ids such as 1.3 and 1.6.
     * Change the labels it looks for with the aliaszero_gravityforms_fields
     * filter, like aliaszero_wpforms_fields.
     *
     * @param array<string,mixed> $entry
     * @param array<string,mixed> $form
     */
    public static function gf_contact(array $entry, array $form): Contact
    {
        $skip = ['html', 'section', 'page', 'captcha', 'honeypot'];
        $rows = [];
        foreach ((array) ($form['fields'] ?? []) as $field) {
            $get = static fn (string $k) => is_object($field) ? ($field->$k ?? null) : (is_array($field) ? ($field[$k] ?? null) : null);
            $type = (string) $get('type');
            if (in_array($type, $skip, true)) {
                continue;
            }
            $id = (string) $get('id');
            $inputs = $get('inputs');
            if (is_array($inputs) && $inputs !== [] && ($type === 'name' || !is_object($field) || !method_exists($field, 'get_value_export'))) {
                $parts = [];
                foreach ($inputs as $in) {
                    $iv = trim((string) ($entry[(string) (is_array($in) ? ($in['id'] ?? '') : '')] ?? ''));
                    if ($iv !== '') {
                        $parts[] = $iv;
                    }
                }
                $value = implode($type === 'name' ? ' ' : ', ', $parts);
            } elseif (is_object($field) && method_exists($field, 'get_value_export')) {
                $value = (string) $field->get_value_export($entry);
            } else {
                $value = (string) ($entry[$id] ?? '');
            }
            $rows[] = [(string) $get('label'), $type, trim($value)];
        }
        $byLabel = (array) apply_filters('aliaszero_gravityforms_fields', [], $form);
        return self::contact_from_rows($rows, (string) ($form['title'] ?? ''), $byLabel);
    }

    // ---- settings page ----------------------------------------------------

    public static function admin_menu(): void
    {
        add_options_page('AliasZero', 'AliasZero', 'manage_options', 'aliaszero-contact', [self::class, 'settings_page']);
    }

    public static function register_settings(): void
    {
        register_setting('aliaszero_contact', self::OPTION, [
            'type' => 'array',
            'sanitize_callback' => [self::class, 'sanitize'],
            'show_in_rest' => false,
        ]);
    }

    /** @param mixed $in */
    public static function sanitize($in): array
    {
        $old = self::settings();
        $in = is_array($in) ? $in : [];
        // Take the address out of "Support <support@example.com>" first:
        // sanitize_email would glue the name onto it.
        $support = trim((string) ($in['support_address'] ?? ''));
        if (preg_match('/<([^<>]+)>\s*$/', $support, $m)) {
            $support = $m[1];
        }
        $support = is_email($support) ? sanitize_email($support) : '';
        $secret = (string) ($in['secret'] ?? '');
        return [
            'endpoint' => esc_url_raw((string) ($in['endpoint'] ?? ''), ['http', 'https']),
            'support_address' => $support,
            // An empty box keeps the saved secret, so the page never has to show it.
            'secret' => $secret === '' ? $old['secret'] : $secret,
            'default_subject' => sanitize_text_field((string) ($in['default_subject'] ?? '')),
            'cf7' => ($in['cf7'] ?? '') === 'replace' ? 'replace' : 'off',
            'wpforms' => ($in['wpforms'] ?? '') === 'replace' ? 'replace' : 'off',
            'gravityforms' => ($in['gravityforms'] ?? '') === 'replace' ? 'replace' : 'off',
        ];
    }

    public static function settings_page(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $s = self::settings();
        $fromConfig = defined('ALIASZERO_SECRET');
        $client = self::client();
        echo '<div class="wrap"><h1>AliasZero</h1>';
        echo '<p>' . esc_html__('Visitors write through this form. AliasZero forwards each message to your own mailbox with a reply address, and your answer leaves from the support address.', 'aliaszero-contact') . '</p>';
        echo '<form method="post" action="options.php">';
        settings_fields('aliaszero_contact');
        $o = esc_attr(self::OPTION);
        echo '<table class="form-table">';
        printf('<tr><th><label for="az-endpoint">%s</label></th><td><input id="az-endpoint" class="regular-text" name="%s[endpoint]" value="%s"><p class="description">%s</p></td></tr>',
            esc_html__('AliasZero address', 'aliaszero-contact'), $o, esc_attr($s['endpoint']),
            esc_html__('The /inbound address of your AliasZero server. Use https:// unless AliasZero runs on this same machine.', 'aliaszero-contact'));
        printf('<tr><th><label for="az-support">%s</label></th><td><input id="az-support" class="regular-text" name="%s[support_address]" value="%s" placeholder="support@example.com"></td></tr>',
            esc_html__('Support address', 'aliaszero-contact'), $o, esc_attr($s['support_address']));
        if ($fromConfig) {
            printf('<tr><th>%s</th><td>%s</td></tr>', esc_html__('Secret', 'aliaszero-contact'), esc_html__('Set in wp-config.php.', 'aliaszero-contact'));
        } else {
            printf('<tr><th><label for="az-secret">%s</label></th><td><input id="az-secret" type="password" autocomplete="new-password" class="regular-text" name="%s[secret]" value="" placeholder="%s"><p class="description">%s</p></td></tr>',
                esc_html__('Secret', 'aliaszero-contact'), $o,
                esc_attr($s['secret'] !== '' ? __('Saved. Leave empty to keep it.', 'aliaszero-contact') : ''),
                esc_html__('ALIASZERO_SECRET from your AliasZero server. Better: add define( \'ALIASZERO_SECRET\', \'...\' ); to wp-config.php.', 'aliaszero-contact'));
        }
        printf('<tr><th><label for="az-subject">%s</label></th><td><input id="az-subject" class="regular-text" name="%s[default_subject]" value="%s"></td></tr>',
            esc_html__('Subject when the visitor leaves it empty', 'aliaszero-contact'), $o, esc_attr($s['default_subject']));
        printf('<tr><th>%s</th><td><label><input type="checkbox" name="%s[cf7]" value="replace"%s> %s</label></td></tr>',
            esc_html__('Contact Form 7', 'aliaszero-contact'), $o, checked($s['cf7'], 'replace', false),
            esc_html__('Send Contact Form 7 forms through AliasZero. The form still sends its own mail when AliasZero is down.', 'aliaszero-contact'));
        printf('<tr><th>%s</th><td><label><input type="checkbox" name="%s[wpforms]" value="replace"%s> %s</label></td></tr>',
            esc_html__('WPForms', 'aliaszero-contact'), $o, checked($s['wpforms'], 'replace', false),
            esc_html__('Send WPForms forms through AliasZero instead of the notification to you. A confirmation to the visitor still goes out, and the form sends its own mail when AliasZero is down.', 'aliaszero-contact'));
        printf('<tr><th>%s</th><td><label><input type="checkbox" name="%s[gravityforms]" value="replace"%s> %s</label></td></tr>',
            esc_html__('Gravity Forms', 'aliaszero-contact'), $o, checked($s['gravityforms'], 'replace', false),
            esc_html__('Send Gravity Forms forms through AliasZero instead of the notification to you. A confirmation to the visitor still goes out, and the form sends its own mail when AliasZero is down.', 'aliaszero-contact'));
        echo '</table>';
        submit_button();
        echo '</form>';
        echo '<p>' . ($client && $client->health()
            ? esc_html__('AliasZero answers.', 'aliaszero-contact')
            : esc_html__('AliasZero does not answer at that address yet, or a setting is missing. The health check only works when AliasZero runs on this machine.', 'aliaszero-contact')) . '</p>';
        echo '<p>' . esc_html__('Put [aliaszero_contact] on any page to show the form.', 'aliaszero-contact') . '</p></div>';
    }
}
