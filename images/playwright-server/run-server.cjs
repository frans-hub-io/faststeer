'use strict';
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => process.exit(0));
}
const cli = require.resolve('../node_modules/playwright-core/cli.js');
process.argv.splice(1, 1, cli);
require(cli);
