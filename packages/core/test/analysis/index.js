// Entry point so that `node --test packages/core/test/analysis/` (directory form) runs this suite on Node 22.
// The repo-wide glob ("packages/*/test/**/*.test.ts") does not match this file, so tests are not run twice.
import './unit.test.ts';
import './fixtures.test.ts';
import './real.test.ts';
