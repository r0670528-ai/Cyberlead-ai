// Both preview and Netlify serve only these files. Functions stay outside the web root.
export const files = new Map([
  ['/', 'index.html'], ['/auditor', 'auditor/index.html'], ['/auditor/', 'auditor/index.html'],
  ['/privacy', 'privacy.html'], ['/terms', 'terms.html'],
  ...['index.html', 'privacy.html', 'terms.html', 'auditor/index.html', 'styles.css', 'robots.txt', 'favicon.svg', 'og-preview.png',
    'assets/vendor/three-0.179.1/three.module.min.js', 'assets/vendor/three-0.179.1/three.core.min.js',
    'assets/vendor/three-0.179.1/LICENSE', 'assets/fonts/inter-LICENSE.txt', 'assets/fonts/jetbrains-mono-LICENSE.txt',
    'app.js', 'qa.js', 'workspace.js', 'core/auditorEngine.js', 'core/csv.js', 'core/dns.js', 'core/spamShield.js',
    'assets/ember.css', 'assets/mascot.css', 'assets/mascot.js', 'assets/home.js',
    'assets/motion.js', 'assets/intro.js', 'auditor/companion.js', 'auditor/companion.css',
    'core/platformAdapter.js', 'core/complianceShield.js', 'core/proof.js', 'core/rules/complianceRules.json',
    'auditor/pro.js', 'auditor/pro.css', 'auditor/bootstrap.js', 'auditor/v25.js', 'auditor/shell.js', 'auditor/storage.js',
    ...['inter', 'jetbrains-mono'].flatMap(font => ['latin', 'cyrillic'].map(lang =>
      'assets/fonts/' + font + '-' + lang + '.woff2')),
  ].map((file) => ['/' + file, file]),
]);
