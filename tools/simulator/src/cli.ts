// SecureChain checkpoint device simulator. Run with `npm run sim -- <command>`.

import { parseArgs } from 'node:util';
import { attack, ATTACKS, isAttack } from './commands/attack.ts';
import { journey } from './commands/journey.ts';
import { load } from './commands/load.ts';
import { nfr } from './commands/nfr.ts';
import { prune } from './commands/prune.ts';
import { setup } from './commands/setup.ts';
import { ConfigError, loadConfig } from './config.ts';
import { SetupNeeded } from './context.ts';
import { ApiError } from './http.ts';
import { KeystoreError } from './keystore.ts';
import { color } from './output.ts';
import { TamperRefused } from './tamper.ts';

const HELP = `SecureChain device simulator

Usage: npm run sim -- <command> [options]

Commands
  setup                      Register checkpoint devices and keep their keys locally
      --count <n>            how many checkpoints (default 4)
      --leg-seconds <s>      minimum transit per route step, time-compressed (default 2)
      --force                register a new route even if the current one still works
  journey <tag>              Scan the item at every checkpoint in order (registers new tags)
      --min-delay <s>        shortest wait between checkpoints (default: leg + 1)
      --max-delay <s>        longest wait between checkpoints (default: leg + 4)
  attack <tag> <type>        Run one attack and check that it's caught. Types:
                             ${ATTACKS.join(', ')}
      --seq <n>              tamper-db: which entry to edit (default: the middle one)
  load                       Concurrent scans from many devices; latency and fork check
      --devices <n>          concurrent devices (default 50)
      --items <n>            items they all scan (default 5)
      --rounds <n>           scans per device, each on a different item (default: every item)
  prune                      List key files for devices the server no longer has
      --yes                  delete them
  nfr                        Measure the non-functional requirements (latency, 50-device
                             concurrency, duplicate rejection, public verify)

Options
  --keystore <dir>           where device keys live (default tools/simulator/.keys)
  -h, --help                 show this help

Configuration comes from the environment and the repo's .env.local, falling
back to \`npx supabase status\` for the local stack. Against the local stack the
seed accounts are used; anywhere else set SIM_ADMIN_EMAIL, SIM_ADMIN_PASSWORD,
SIM_OPERATOR_EMAIL, and SIM_OPERATOR_PASSWORD. tamper-db only ever touches a
local database.`;

function number(value: string | undefined, flag: string): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n)) throw new UsageError(`${flag} must be a number.`);
  return n;
}

class UsageError extends Error {}

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      count: { type: 'string' },
      'leg-seconds': { type: 'string' },
      force: { type: 'boolean' },
      yes: { type: 'boolean' },
      'min-delay': { type: 'string' },
      'max-delay': { type: 'string' },
      seq: { type: 'string' },
      devices: { type: 'string' },
      items: { type: 'string' },
      rounds: { type: 'string' },
      keystore: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [command, ...args] = positionals;
  if (values.help || !command || command === 'help') {
    console.log(HELP);
    return command || values.help ? 0 : 2;
  }

  const cfg = loadConfig(values.keystore ? { keystoreDir: values.keystore } : {});
  switch (command) {
    case 'setup': {
      const count = number(values.count, '--count');
      const legSeconds = number(values['leg-seconds'], '--leg-seconds');
      await setup(cfg, {
        ...(count !== undefined && { count }),
        ...(legSeconds !== undefined && { legSeconds }),
        force: values.force ?? false,
      });
      return 0;
    }
    case 'journey': {
      const [tag] = args;
      if (!tag) throw new UsageError('journey needs a tag, e.g. `journey DEMO-001`.');
      const minDelay = number(values['min-delay'], '--min-delay');
      const maxDelay = number(values['max-delay'], '--max-delay');
      const result = await journey(cfg, tag, {
        ...(minDelay !== undefined && { minDelay }),
        ...(maxDelay !== undefined && { maxDelay }),
      });
      return result.passed ? 0 : 1;
    }
    case 'attack': {
      const [tag, type] = args;
      if (!tag || !type)
        throw new UsageError(`attack needs a tag and a type: ${ATTACKS.join(', ')}.`);
      if (!isAttack(type))
        throw new UsageError(`Unknown attack "${type}". Types: ${ATTACKS.join(', ')}.`);
      const seq = number(values.seq, '--seq');
      const result = await attack(cfg, tag, type, seq !== undefined ? { seq } : {});
      return result.passed ? 0 : 1;
    }
    case 'load': {
      const devices = number(values.devices, '--devices');
      const items = number(values.items, '--items');
      const rounds = number(values.rounds, '--rounds');
      const report = await load(cfg, {
        ...(devices !== undefined && { devices }),
        ...(items !== undefined && { items }),
        ...(rounds !== undefined && { rounds }),
      });
      return report.passed ? 0 : 1;
    }
    case 'prune': {
      await prune(cfg, { yes: values.yes ?? false });
      return 0;
    }
    case 'nfr': {
      const results = await nfr(cfg);
      return results.every((r) => r.passed) ? 0 : 1;
    }
    default:
      throw new UsageError(`Unknown command "${command}". Run with --help.`);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    const known = [
      UsageError,
      ConfigError,
      SetupNeeded,
      ApiError,
      KeystoreError,
      TamperRefused,
      RangeError,
    ];
    const message = error instanceof Error ? error.message : String(error);
    console.error(color.bad(`\n${message}`));
    if (!known.some((type) => error instanceof type) && error instanceof Error && error.stack) {
      console.error(color.dim(error.stack));
    }
    process.exitCode = error instanceof UsageError ? 2 : 1;
  },
);
