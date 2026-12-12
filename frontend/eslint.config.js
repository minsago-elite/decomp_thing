import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  // build/ holds generated scratch, such as the base decoder materialized by the compatibility test.
  { ignores: ['node_modules/**', 'build/**'] },
  {
    files: ['**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      'no-restricted-imports': ['error', {
        patterns: [{
          group: ['react', 'react-dom', 'react-dom/*', 'preact/compat', 'preact/compat/*'],
          message: 'Use native Preact APIs; compatibility packages need an architecture review.',
        }],
      }],
    },
  },
);
