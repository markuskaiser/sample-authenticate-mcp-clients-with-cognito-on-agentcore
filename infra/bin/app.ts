// CDK app of the sample. All environment values come from context (infra/cdk.context.json or
// `-c key=value`, see infra/cdk.context.example.json); invalid context aborts with exit code 1.
import { App } from 'aws-cdk-lib';
import { buildStacks } from '../lib/app';
import { readConfig, type AppConfig } from '../lib/config';
import { assertRuntimeCode } from '../lib/runtime-stack';

const app = new App();

let config: AppConfig;
let runtimeCodePath: string;
try {
  config = readConfig(app);
  runtimeCodePath = assertRuntimeCode();
} catch (error) {
  console.error(`agentcore-auth: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}

buildStacks(app, config, runtimeCodePath);
