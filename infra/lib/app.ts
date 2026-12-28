import type { App } from 'aws-cdk-lib';
import { CERTIFICATE_REGION, CertificatesStack } from './certificates-stack';
import type { AppConfig } from './config';
import { EdgeStack } from './edge-stack';
import { GatewayStack } from './gateway-stack';
import { IdentityStack } from './identity-stack';
import { RuntimeStack, runtimeInvocationPath } from './runtime-stack';

export interface SampleStacks {
  readonly certificates: CertificatesStack;
  readonly identity: IdentityStack;
  readonly gateway: GatewayStack;
  readonly runtime: RuntimeStack;
  readonly edge: EdgeStack;
}

/**
 * Creates the five stacks of the sample: `<StackPrefix>Certificates` in us-east-1 and
 * `Identity`, `Runtime`, `Gateway` and `Edge` in the configured region. The gateway depends on
 * the runtime stack, which hosts the gateway's MCP server target. Cross-stack and
 * cross-region references render as `Fn::GetStackOutput` (flag
 * `@aws-cdk/core:defaultCrossStackReferences` = `weak` in infra/cdk.json).
 */
export function buildStacks(app: App, config: AppConfig, runtimeCodePath: string): SampleStacks {
  const env = { account: config.account, region: config.region };
  const name = (suffix: string) => `${config.stackPrefix}${suffix}`;

  const certificates = new CertificatesStack(app, name('Certificates'), {
    env: { account: config.account, region: CERTIFICATE_REGION },
    config,
  });
  const identity = new IdentityStack(app, name('Identity'), {
    env,
    config,
    certificate: certificates.certificate,
  });
  const runtime = new RuntimeStack(app, name('Runtime'), {
    env,
    config,
    userPool: identity.userPool,
    codePath: runtimeCodePath,
  });
  const gateway = new GatewayStack(app, name('Gateway'), {
    env,
    config,
    userPool: identity.userPool,
    rentalsRuntime: runtime.rentalsRuntime,
    rentalsRuntimeUrl: runtime.rentalsRuntimeUrl,
  });
  const edge = new EdgeStack(app, name('Edge'), {
    env,
    config,
    gatewayUrl: gateway.gatewayUrl,
    userPoolId: identity.userPool.userPoolId,
    userPool: identity.userPool,
    consentTable: identity.consentTable,
    certificate: certificates.certificate,
    runtimeInvocationPath: runtimeInvocationPath(runtime.runtime.agentRuntimeArn),
  });
  return { certificates, identity, gateway, runtime, edge };
}
