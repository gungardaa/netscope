export const windowsTrace = [
  "Tracing route to example.com [192.0.2.10]",
  "over a maximum of 30 hops:",
  "",
  "  1    <1 ms     2 ms     *    gateway [192.168.1.1]",
  "  2     *        *        *    Request timed out.",
  "  3     9 ms    10 ms    11 ms  example.com [192.0.2.10]",
  "",
  "Trace complete.",
].join("\r\n");

export const unixTrace = [
  "traceroute to example.com (2001:db8::10), 30 hops max",
  " 1  router (fe80::1%eth0)  0.407 ms  0.213 ms  *",
  " 2  first (2001:db8::1)  5.1 ms !H second (2001:db8::2)  6.2 ms",
  " 3  2001:db8::10  3.1 ms  3.2 ms",
].join("\n");
