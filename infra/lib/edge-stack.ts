import { CfnOutput, Fn, Stack, type StackProps } from 'aws-cdk-lib';
import type * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import type * as cognito from 'aws-cdk-lib/aws-cognito';
import type * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as route53 from 'aws-cdk-lib/aws-route53';
import * as targets from 'aws-cdk-lib/aws-route53-targets';
import type { Construct } from 'constructs';
import { hostedZone } from './certificates-stack';
import type { AppConfig } from './config';
import { CONSENT_GATE_PATH_PATTERN, ConsentGate } from './consent-gate';
import {
  AUTHORIZATION_SERVER_PATH,
  PROTECTED_RESOURCE_PATH,
  authorizationServerMetadata,
  challengeFunctionCode,
  protectedResourceFunctionCode,
  protectedResourceMetadata,
  resourceScopes,
  staticJsonFunctionCode,
} from './edge-functions';
import { cognitoIssuer } from './gateway-stack';

/** Path pattern of the runtime route; `/runtime/mcp` is its only served path. */
export const RUNTIME_PATH_PATTERN = '/runtime/*';
/** Endpoint qualifier the runtime route invokes. */
export const RUNTIME_QUALIFIER = 'DEFAULT';
/** Path of the OpenID Connect discovery document; some clients check this in addition to RFC 8414. */
const OPENID_CONFIGURATION_PATH = '/.well-known/openid-configuration';

/**
 * Header in which CloudFront tells the gateway which public host to advertise in its own
 * challenge and metadata (`domainOverride`). Set as an origin custom header so CloudFront
 * overwrites any value the viewer sends (F7).
 */
const GATEWAY_DOMAIN_HEADER = 'x-amzn-bedrock-agentcore-gateway-domain';

export interface EdgeStackProps extends StackProps {
  readonly config: AppConfig;
  /** MCP endpoint of the gateway (`GatewayStack.gatewayUrl`); its host is the default origin. */
  readonly gatewayUrl: string;
  readonly userPoolId: string;
  /** The user pool; the consent gate (`consentGate`) creates its app client in it. */
  readonly userPool: cognito.IUserPool;
  /** Consent table of the Identity stack; required with `consentGate`. */
  readonly consentTable?: dynamodb.ITable;
  /** us-east-1 certificate for `domainName`. */
  readonly certificate: acm.ICertificate;
  /** `runtimeInvocationPath(runtime.agentRuntimeArn)` of the runtime stack. */
  readonly runtimeInvocationPath: string;
}

/**
 * Discovery facade: one CloudFront distribution on the public MCP host in front of both servers.
 *
 * - `/mcp` and every other path go to AgentCore Gateway unchanged, including the `Authorization`
 *   header. The origin custom header `x-amzn-bedrock-agentcore-gateway-domain` tells the gateway
 *   which public host to advertise in its own 401 challenge and protected resource metadata.
 * - `/runtime/mcp` goes to AgentCore Runtime, rewritten to the runtime's invocation path.
 * - A viewer-request function on the runtime route answers requests without a token with a 401
 *   challenge. Requests with a token always reach the service, whose JWT authorizer checks every
 *   token; the facade grants no access.
 *
 * In `facade` mode (`config.authServerMetadata === 'facade'`):
 * - `/.well-known/oauth-protected-resource*` is answered by a CloudFront Function serving
 *   the metadata for both MCP resources, with the facade host as authorization server.
 * - `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` are
 *   answered by a CloudFront Function serving the RFC 8414 document, which lists `none` in
 *   `token_endpoint_auth_methods_supported` so CIMD clients (Claude Code, Codex) prefer CIMD.
 *
 * In `cognito` mode (`config.authServerMetadata === 'cognito'`):
 * - The gateway answers its own 401 challenge and metadata directly (via `domainOverride`).
 * - `/.well-known/oauth-protected-resource/runtime/mcp` is answered by a CloudFront Function
 *   serving the runtime metadata with the Cognito issuer as authorization server.
 */
export class EdgeStack extends Stack {
  public readonly distribution: cloudfront.Distribution;

  constructor(scope: Construct, id: string, props: EdgeStackProps) {
    super(scope, id, {
      description: 'MCP inbound auth sample: CloudFront discovery facade for /mcp and /runtime/mcp',
      ...props,
    });
    const { config, gatewayUrl, userPoolId, userPool, consentTable } = props;
    const { certificate, runtimeInvocationPath } = props;
    const { domainName, gatewayResourceUrl, runtimeResourceUrl } = config;
    // https://<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp -> host part.
    const gatewayHost = Fn.select(2, Fn.split('/', gatewayUrl));

    const viewerFunction = (functionId: string, comment: string, code: string) =>
      new cloudfront.Function(this, functionId, {
        comment,
        runtime: cloudfront.FunctionRuntime.JS_2_0,
        code: cloudfront.FunctionCode.fromInline(code),
      });

    // Always present: 401 challenge and path rewrite for the runtime route.
    const runtimeRoute = viewerFunction(
      'RuntimeRoute',
      'MCP sample: 401 challenge and invocation path for the runtime route',
      challengeFunctionCode(runtimeResourceUrl, {
        uri: runtimeInvocationPath,
        qualifier: RUNTIME_QUALIFIER,
      }),
    );

    // The gateway origin receives a custom header so the gateway knows its public host without
    // relying on the viewer's Host header.
    const gatewayOrigin = new origins.HttpOrigin(gatewayHost, {
      protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
      originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
      customHeaders: { [GATEWAY_DOMAIN_HEADER]: domainName },
    });
    // Shared by all runtimes of the region; it routes by the invocation path.
    const runtimeOrigin = new origins.HttpOrigin(
      `bedrock-agentcore.${config.region}.amazonaws.com`,
      {
        protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
        originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2],
      },
    );

    // A reverse proxy: nothing is cached, every viewer header except Host reaches the service
    // (it routes by its own host name), including Authorization and the MCP headers.
    const proxyBehavior = (
      origin: cloudfront.IOrigin,
      fn: cloudfront.IFunction,
    ): cloudfront.BehaviorOptions => ({
      origin,
      viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
      allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
      cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
      functionAssociations: [
        { function: fn, eventType: cloudfront.FunctionEventType.VIEWER_REQUEST },
      ],
    });
    const metadataBehavior = (fn: cloudfront.IFunction): cloudfront.BehaviorOptions => ({
      origin: gatewayOrigin,
      viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
      allowedMethods: cloudfront.AllowedMethods.ALLOW_GET_HEAD,
      cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
      functionAssociations: [
        { function: fn, eventType: cloudfront.FunctionEventType.VIEWER_REQUEST },
      ],
    });

    // Additional behaviors depend on the authorization server metadata mode.
    const additionalBehaviors: Record<string, cloudfront.BehaviorOptions> = {
      [RUNTIME_PATH_PATTERN]: proxyBehavior(runtimeOrigin, runtimeRoute),
    };

    if (config.authServerMetadata === 'facade') {
      // Facade mode: the CloudFront distribution serves its own authorization server metadata
      // (listing `none`) and protected resource metadata (naming the facade host). The gateway
      // route still has no function; domainOverride points the gateway's 401 at the facade host,
      // whose protected resource metadata this function answers.
      const issuerUrl = cognitoIssuer(config.region, userPoolId);
      // The consent gate becomes the authorization endpoint (consentGate).
      if (config.consentGate && !consentTable) {
        throw new Error('consentGate needs the consent table of the Identity stack');
      }
      const gate =
        config.consentGate && consentTable
          ? new ConsentGate(this, 'ConsentGate', { config, userPool, userPoolId, consentTable })
          : undefined;
      if (gate) {
        additionalBehaviors[CONSENT_GATE_PATH_PATTERN] = gate.behavior;
      }
      const facadeProtectedResource = viewerFunction(
        'ProtectedResourceMetadata',
        'MCP sample: protected resource metadata for both MCP resources, naming the facade as authorization server',
        protectedResourceFunctionCode([
          protectedResourceMetadata(gatewayResourceUrl, config.origin),
          protectedResourceMetadata(runtimeResourceUrl, config.origin),
        ]),
      );
      const facadeAuthServer = viewerFunction(
        'AuthorizationServerMetadata',
        'MCP sample: authorization server metadata for the facade with CIMD and DCR support',
        staticJsonFunctionCode(
          authorizationServerMetadata({
            origin: config.origin,
            loginBaseUrl: config.loginBaseUrl,
            issuerUrl,
            scopes: [...resourceScopes(gatewayResourceUrl), ...resourceScopes(runtimeResourceUrl)],
            openDcr: config.openDcr,
            authorizationEndpoint: gate?.authorizationEndpoint,
          }),
        ),
      );
      // The wildcard covers the root, /mcp, /runtime/mcp and any other path under the prefix.
      additionalBehaviors[`${PROTECTED_RESOURCE_PATH}*`] =
        metadataBehavior(facadeProtectedResource);
      // RFC 8414 location; the same document is also at the OpenID Connect discovery path.
      additionalBehaviors[AUTHORIZATION_SERVER_PATH] = metadataBehavior(facadeAuthServer);
      additionalBehaviors[OPENID_CONFIGURATION_PATH] = metadataBehavior(facadeAuthServer);
    } else {
      // Cognito mode: the gateway answers its own 401 and metadata via domainOverride.
      // Only the runtime route needs a function for its protected resource metadata.
      const runtimeProtectedResource = viewerFunction(
        'ProtectedResourceMetadata',
        'MCP sample: protected resource metadata of the runtime MCP resource',
        protectedResourceFunctionCode([
          protectedResourceMetadata(runtimeResourceUrl, cognitoIssuer(config.region, userPoolId)),
        ]),
      );
      additionalBehaviors[`${PROTECTED_RESOURCE_PATH}/runtime/mcp`] =
        metadataBehavior(runtimeProtectedResource);
    }

    const distribution = new cloudfront.Distribution(this, 'Distribution', {
      comment: 'MCP sample discovery facade',
      domainNames: [domainName],
      certificate,
      httpVersion: cloudfront.HttpVersion.HTTP2_AND_3,
      priceClass: cloudfront.PriceClass.PRICE_CLASS_100,
      // The gateway serves its own 401 challenge and metadata via domainOverride; no function needed.
      defaultBehavior: {
        origin: gatewayOrigin,
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.HTTPS_ONLY,
        allowedMethods: cloudfront.AllowedMethods.ALLOW_ALL,
        cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED,
        originRequestPolicy: cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
      },
      additionalBehaviors,
    });
    this.distribution = distribution;

    const zone = hostedZone(this, 'Zone', config);
    const target = route53.RecordTarget.fromAlias(new targets.CloudFrontTarget(distribution));
    new route53.ARecord(this, 'Alias', { zone, recordName: domainName, target });
    new route53.AaaaRecord(this, 'AliasIpv6', { zone, recordName: domainName, target });

    new CfnOutput(this, 'GatewayMcpUrl', { value: gatewayResourceUrl });
    new CfnOutput(this, 'RuntimeMcpUrl', { value: runtimeResourceUrl });
    new CfnOutput(this, 'DistributionId', { value: distribution.distributionId });
    new CfnOutput(this, 'DistributionDomainName', { value: distribution.distributionDomainName });
  }
}
