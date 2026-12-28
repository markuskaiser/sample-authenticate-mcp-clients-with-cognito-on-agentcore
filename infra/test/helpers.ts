import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { App } from 'aws-cdk-lib';

const INFRA_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');

function readJson(file: string): Record<string, unknown> {
  return JSON.parse(readFileSync(join(INFRA_DIR, file), 'utf8')) as Record<string, unknown>;
}

/** Feature flags from infra/cdk.json, as the CDK CLI passes them. */
export const CDK_JSON_CONTEXT = readJson('cdk.json').context as Record<string, unknown>;
/** The documented example context, infra/cdk.context.example.json. */
export const EXAMPLE_CONTEXT = readJson('cdk.context.example.json');

/**
 * An app with the cdk.json flags, the example context and `overrides` on top. An override with
 * the value `undefined` removes the key.
 */
export function testApp(overrides: Record<string, unknown> = {}): App {
  const context: Record<string, unknown> = { ...CDK_JSON_CONTEXT, ...EXAMPLE_CONTEXT };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) {
      delete context[key];
    } else {
      context[key] = value;
    }
  }
  return new App({ context });
}
