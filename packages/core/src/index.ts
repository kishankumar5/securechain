// @securechain/core: shared by the web app, Edge Functions (Deno), and the
// device simulator. Byte formats are specified in docs/FORMATS.md.

export {
  EncodingError,
  UUID_RE,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  int64BE,
  isHex,
  randomBytes,
  utf8,
  uuidToBytes,
} from './bytes.ts';
export {
  CanonicalJsonError,
  KEY_RE,
  canonicalize,
  type JsonObject,
  type JsonPrimitive,
  type JsonValue,
} from './canonical.ts';
export {
  DOMAIN_TAGS,
  computeEntryHash,
  domainPrefix,
  genesisHash,
  sha256Bytes,
  sha256Hex,
} from './hash.ts';
export {
  NONCE_RE,
  SCAN_MAX_AGE_MS,
  SCAN_MAX_FUTURE_MS,
  ScanPayloadError,
  TAG_ID_RE,
  TIMESTAMP_RE,
  checkScanTimestamp,
  createScanPayload,
  randomNonce,
  validateScanPayload,
  type ScanPayload,
  type ScanTimestampCheck,
} from './payload.ts';
export {
  buildSignedMessage,
  createSignedScan,
  generateKeyPair,
  isValidPublicKey,
  publicKeyFromSecretKey,
  scanSigningBytes,
  signScan,
  verifyScan,
  type DeviceKeyPair,
  type ScanSubmission,
  type SignedMessageFields,
} from './signing.ts';
export {
  verifyChain,
  type ChainDevice,
  type ChainEntry,
  type ChainIssue,
  type ChainIssueCode,
  type ChainItem,
  type ChainVerification,
} from './chain.ts';
export {
  byteaToHex,
  chainDeviceFromRow,
  chainEntryFromRow,
  chainItemFromRow,
  hexToBytea,
  routeDeviceFromRow,
  timestampToMs,
  type DeviceRow,
  type RouteDeviceRow,
  type ItemRow,
  type LedgerEntryRow,
} from './rows.ts';
export {
  DEFAULT_RULE_CONFIG,
  evaluateScan,
  type AnomalyFinding,
  type AnomalyRuleConfig,
  type AnomalySeverity,
  type RouteDevice,
  type ScanEvaluationContext,
  type ScanRule,
} from './anomalies.ts';
export {
  SCAN_RULES,
  brokenChain,
  defaultMinTransitSeconds,
  distanceMeters,
  impossibleTravel,
  outOfOrder,
  signatureMismatchFinding,
  skippedCheckpoint,
} from './rules.ts';
