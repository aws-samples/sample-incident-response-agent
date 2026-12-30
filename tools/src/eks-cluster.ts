type Json = Record<string, unknown>;

const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});

/**
 * The description of a cluster, without its certificate and the activation code of the EKS
 * Connector.
 */
export function clusterAttributes(cluster: Json): Json {
  const { certificateAuthority: _ca, ...attributes } = cluster;
  if (attributes.connectorConfig) attributes.connectorConfig = { ...obj(attributes.connectorConfig), activationCode: undefined };
  return attributes;
}
