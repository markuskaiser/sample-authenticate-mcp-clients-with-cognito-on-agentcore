import { CfnOutput, Stack, type StackProps } from 'aws-cdk-lib';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as route53 from 'aws-cdk-lib/aws-route53';
import type { Construct } from 'constructs';
import type { AppConfig } from './config';

/** Region of certificates for CloudFront and Cognito custom domains. */
export const CERTIFICATE_REGION = 'us-east-1';

/** The existing public hosted zone from the context; the sample never creates a zone. */
export function hostedZone(scope: Construct, id: string, config: AppConfig): route53.IHostedZone {
  return route53.PublicHostedZone.fromHostedZoneAttributes(scope, id, {
    hostedZoneId: config.hostedZone.id,
    zoneName: config.hostedZone.name,
  });
}

export interface CertificatesStackProps extends StackProps {
  readonly config: AppConfig;
}

/**
 * Certificate for the public MCP host and, with a custom managed login domain, the login host.
 * A separate stack in us-east-1, because CloudFront and Cognito custom domains accept only
 * certificates from there. DNS validation writes its records into the hosted zone.
 */
export class CertificatesStack extends Stack {
  public readonly certificate: acm.ICertificate;

  constructor(scope: Construct, id: string, props: CertificatesStackProps) {
    super(scope, id, {
      description: 'MCP inbound auth sample: certificate for the MCP and login hosts (us-east-1)',
      ...props,
    });
    const { config } = props;

    const certificate = new acm.Certificate(this, 'Certificate', {
      domainName: config.domainName,
      subjectAlternativeNames:
        config.login.kind === 'custom' ? [config.login.domainName] : undefined,
      validation: acm.CertificateValidation.fromDns(hostedZone(this, 'Zone', config)),
    });
    this.certificate = certificate;

    new CfnOutput(this, 'CertificateArn', { value: certificate.certificateArn });
  }
}
