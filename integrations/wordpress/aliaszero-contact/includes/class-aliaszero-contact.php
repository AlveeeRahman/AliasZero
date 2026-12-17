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
 * to, and the optional Contact Form 7 hook.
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

    public static function boot(string $file): void
    {
        self::$file = $file;
        add_action('init', [self::class, 'register_shortcode']);
        add_action('rest_api_init', [self::class, 'register_route']);
        add_action('admin_menu', [self::class, 'admin_menu']);
        add_action('admin_init', [self::class, 'register_settings']);
        add_filter('wpcf7_skip_mail', [self::class, 'cf7_skip_mail'], 10, 2);
    }

    /** @return array{endpoint:string,support_address:string,secret:string,default_subject:string,cf7:string} */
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
            return new Client($s['endpoint'], self::secret(), $s['support_address']);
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
        echo '</table>';
        submit_button();
        echo '</form>';
        echo '<p>' . ($client && $client->health()
            ? esc_html__('AliasZero answers.', 'aliaszero-contact')
            : esc_html__('AliasZero does not answer at that address yet, or a setting is missing. The health check only works when AliasZero runs on this machine.', 'aliaszero-contact')) . '</p>';
        echo '<p>' . esc_html__('Put [aliaszero_contact] on any page to show the form.', 'aliaszero-contact') . '</p></div>';
    }
}
