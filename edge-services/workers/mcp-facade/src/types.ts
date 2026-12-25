export interface JsonSchema {
  type?: string | string[];
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  enum?: unknown[];
  const?: unknown;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  pattern?: string;
  format?: string;
  default?: unknown;
  oneOf?: JsonSchema[];
  anyOf?: JsonSchema[];
}

export interface McpToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: JsonSchema;
  annotations: McpToolAnnotations;
}

export interface HttpBinding {
  operationId: string;
  method: "GET" | "POST" | string;
  pathTemplate: string;
  layer: string;
  mode: string;
  auth: string;
  pathParams: string[];
  queryParams: string[];
  hasBody: boolean;
  bodyFields: string[];
}

export interface McpManifest {
  schemaVersion: string;
  sourceSpec: string;
  openapiVersion: string;
  apiVersion: string;
  tools: McpToolDefinition[];
  httpBindings: Record<string, HttpBinding>;
}

export interface CoreErrorDetail {
  code: string;
  message: string;
  retryable: boolean;
  request_id: string;
  details: Record<string, unknown>;
}

export interface CoreErrorEnvelope {
  error: CoreErrorDetail;
}

export interface JwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
}

export interface JwtClaims {
  sub?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  tid?: string;
  scope?: string;
  [key: string]: unknown;
}

export interface VerifiedPrincipal {
  token: string;
  header: JwtHeader;
  claims: JwtClaims;
}
