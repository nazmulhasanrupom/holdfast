// A planted WordPress site for the tests. Nothing here is real malware: a comment or an echo is enough.
export const DB_PASSWORD = 'smtest-wp-secret-Kd83';
export const CONTENT_MARK = 'smtest-content-mark';

export const WP_CONFIG = `<?php
define('DB_NAME', 'shop');
define('DB_USER', 'shop');
define('DB_PASSWORD', '${DB_PASSWORD}');
define('AUTH_KEY', '${DB_PASSWORD}-key');
`;

/** Path below the site folder: what is in it. */
export const FILES = {
  'wp-includes/version.php': "<?php\n$wp_version = '6.8';\n",
  'wp-config.php': WP_CONFIG,
  'index.php': '<?php\n// site\n',
  'wp-content/uploads/index.php': '<?php\n// Silence is golden.\n',
  'wp-content/uploads/2026/index.php': '<?php /* nothing */ ?>\n',
  'wp-content/uploads/2026/01/shell.php': `<?php echo '${CONTENT_MARK}';\n`,
  'wp-content/uploads/2026/01/index.php': `<?php // x\recho '${CONTENT_MARK}';\n`,
  'wp-content/uploads/2026/01/photo.php.jpg': `<?php echo '${CONTENT_MARK}';\n`,
  'wp-content/uploads/2026/01/photo.jpg': 'jpg',
  "wp-content/uploads/2026/01/odd 'name\n\twith\u001b.phtml": `<?php echo '${CONTENT_MARK}';\n`,
  'wp-content/uploads/elementor/forms/.htaccess': `# ${CONTENT_MARK}\nAddHandler application/x-httpd-php .jpg\n`,
  'wp-content/uploads/elementor/.user.ini': `auto_prepend_file=/tmp/${CONTENT_MARK}\n`,
  'wp-content/uploads/elementor/safe/.htaccess': 'SetHandler none\nAddType text/plain .php\nphp_flag engine off\n',
};

const stamp = (day) => `${String(day.getUTCDate()).padStart(2, '0')}/${day.toUTCString().slice(8, 11)}/${day.getUTCFullYear()}:${day.toISOString().slice(11, 19)} +0000`;

export const logLine = (ip, request, status, { day = new Date(), bytes = 10, vhost = '' } = {}) =>
  `${vhost}${ip} - - [${stamp(day)}] "${request}" ${status} ${bytes} "https://referrer.example/private" "smtest-agent/1.0"\n`;
