import { spawnSync } from 'node:child_process';

function run(command, args) {
  const result = spawnSync(command, args, { stdio: 'inherit' });
  if (result.error) {
    console.error(`Could not run ${command}: ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) process.exit(result.status);
}

const insideRepo = spawnSync('git', ['rev-parse', '--is-inside-work-tree'], {
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'ignore']
});

if (insideRepo.status !== 0 || insideRepo.stdout.trim() !== 'true') {
  console.error('This folder is not a Git checkout. Install updates by replacing the app folder with a new release zip, or distribute chatx with git clone.');
  process.exit(1);
}

run('git', ['pull', '--ff-only']);
run('npm', ['install']);

console.log('Update complete. Restart any running chatx clients or servers.');
