function publicLink(value: string | undefined) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password
      ? url.href
      : null;
  } catch {
    return null;
  }
}
export const siteOrigin = "https://ardanareswara-netscope.vercel.app";
export const repositoryUrl = publicLink(process.env.NETSCOPE_REPOSITORY_URL);
export const issueTrackerUrl = publicLink(
  process.env.NETSCOPE_ISSUE_TRACKER_URL,
);
