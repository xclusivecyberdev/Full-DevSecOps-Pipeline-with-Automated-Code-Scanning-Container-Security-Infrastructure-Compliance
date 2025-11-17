// ESLint Security Configuration
// Focuses on detecting security vulnerabilities in JavaScript/TypeScript code

module.exports = {
  env: {
    browser: true,
    es2021: true,
    node: true
  },
  extends: [
    'eslint:recommended',
    'plugin:security/recommended'
  ],
  plugins: [
    'security',
    'no-secrets'
  ],
  parserOptions: {
    ecmaVersion: 'latest',
    sourceType: 'module',
    ecmaFeatures: {
      jsx: true
    }
  },
  rules: {
    // Security Plugin Rules
    'security/detect-object-injection': 'error',
    'security/detect-non-literal-regexp': 'warn',
    'security/detect-unsafe-regex': 'error',
    'security/detect-buffer-noassert': 'error',
    'security/detect-child-process': 'error',
    'security/detect-disable-mustache-escape': 'error',
    'security/detect-eval-with-expression': 'error',
    'security/detect-no-csrf-before-method-override': 'error',
    'security/detect-non-literal-fs-filename': 'warn',
    'security/detect-non-literal-require': 'warn',
    'security/detect-possible-timing-attacks': 'warn',
    'security/detect-pseudoRandomBytes': 'error',
    'security/detect-bidi-characters': 'error',

    // No Secrets Plugin
    'no-secrets/no-secrets': ['error', {
      'tolerance': 4.2,
      'additionalRegexes': {
        'AWS Access Key': 'AKIA[0-9A-Z]{16}',
        'AWS Secret Key': '[0-9a-zA-Z/+]{40}',
        'GitHub Token': 'ghp_[0-9a-zA-Z]{36}',
        'Slack Token': 'xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24,32}',
        'Google API Key': 'AIza[0-9A-Za-z-_]{35}',
        'JWT Token': 'eyJ[A-Za-z0-9-_=]+\\.eyJ[A-Za-z0-9-_=]+\\.[A-Za-z0-9-_.+/=]+'
      }
    }],

    // Additional Security Rules
    'no-eval': 'error',
    'no-implied-eval': 'error',
    'no-new-func': 'error',
    'no-script-url': 'error',

    // Prevent XSS
    'no-inner-declarations': 'error',

    // Prevent prototype pollution
    'no-proto': 'error',
    'no-extend-native': 'error',

    // Prevent timing attacks
    'no-eq-null': 'error',
    'eqeqeq': ['error', 'always'],

    // Enforce secure patterns
    'no-console': 'warn',
    'no-debugger': 'error',

    // Prevent injection attacks
    'no-useless-concat': 'error',
    'prefer-template': 'warn',

    // Best practices for async code
    'require-await': 'warn',
    'no-async-promise-executor': 'error',

    // Prevent accidental globals
    'no-undef': 'error',
    'no-implicit-globals': 'error'
  },
  overrides: [
    {
      files: ['*.ts', '*.tsx'],
      parser: '@typescript-eslint/parser',
      plugins: ['@typescript-eslint'],
      extends: [
        'plugin:@typescript-eslint/recommended'
      ],
      rules: {
        '@typescript-eslint/no-explicit-any': 'error',
        '@typescript-eslint/no-unsafe-assignment': 'warn',
        '@typescript-eslint/no-unsafe-call': 'warn',
        '@typescript-eslint/no-unsafe-member-access': 'warn',
        '@typescript-eslint/no-unsafe-return': 'warn'
      }
    },
    {
      files: ['*.jsx', '*.tsx'],
      extends: ['plugin:react/recommended'],
      plugins: ['react'],
      settings: {
        react: {
          version: 'detect'
        }
      },
      rules: {
        'react/no-danger': 'error',
        'react/no-danger-with-children': 'error',
        'react/no-unescaped-entities': 'error',
        'react/jsx-no-script-url': 'error',
        'react/jsx-no-target-blank': 'error'
      }
    }
  ]
};
