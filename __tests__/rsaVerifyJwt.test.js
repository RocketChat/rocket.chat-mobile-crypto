import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keys, cases } from './fixtures/rs256.json';

const describeApple = process.platform === 'darwin' ? describe : describe.skip;

describeApple('RS256 verification with Security.framework', () => {
  let verifier;

  beforeAll(() => {
    verifier = join(mkdtempSync(join(tmpdir(), 'mobile-crypto-')), 'verifyJwt');
    execFileSync('xcrun', [
      'clang',
      '-fobjc-arc',
      '-framework',
      'Foundation',
      '-framework',
      'Security',
      '-Iios/algorithms',
      'ios/algorithms/CryptoUtils.m',
      'ios/algorithms/RSACrypto.m',
      '__tests__/verifyJwt.m',
      '-o',
      verifier,
    ]);
  });

  test.each(cases)('$name', ({ key, jwt, payload }) => {
    const { status, stdout } = spawnSync(verifier, {
      input: JSON.stringify({ key: keys[key], jwt }),
      encoding: 'utf8',
    });
    expect(status).toBe(payload === undefined ? 1 : 0);
    expect(stdout).toBe(payload ?? '');
  });
});
