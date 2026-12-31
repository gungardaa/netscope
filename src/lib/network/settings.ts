export const runningOnVercel = process.env.VERCEL === "1";
export const providerToolsEnabled =
  !runningOnVercel || process.env.NETSCOPE_ENABLE_NETWORK_TOOLS === "1";
export const connectionToolEnabled = runningOnVercel && providerToolsEnabled;
export const securityProviderToolsEnabled =
  !runningOnVercel ||
  (providerToolsEnabled &&
    process.env.NETSCOPE_ENABLE_SECURITY_PROVIDER_TOOLS === "1");
export const observationPoint = runningOnVercel
  ? process.env.VERCEL_REGION
    ? `NetScope server on Vercel (${process.env.VERCEL_REGION})`
    : "NetScope server on Vercel"
  : "NetScope server (local runtime)";
