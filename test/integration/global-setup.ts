import net from "node:net";

const services = [
  { name: "OpenLDAP (ldap)", url: process.env.IT_LDAP_URL ?? "ldap://127.0.0.1:13389" },
  { name: "OpenLDAP (ldaps)", url: process.env.IT_LDAPS_URL ?? "ldaps://localhost:16636" },
  {
    name: "Mailpit (smtp)",
    url: `smtp://${process.env.IT_SMTP_HOST ?? "127.0.0.1"}:${process.env.IT_SMTP_PORT ?? "11025"}`,
  },
  { name: "Mailpit (http)", url: process.env.IT_MAILPIT_URL ?? "http://127.0.0.1:18025" },
];

function reachable(url: string): Promise<boolean> {
  const { hostname, port } = new URL(url);
  return new Promise((resolve) => {
    const socket = net.connect({ host: hostname.replace(/^\[|\]$/g, ""), port: Number(port) });
    socket.setTimeout(2_000);
    socket.once("connect", () => (socket.destroy(), resolve(true)));
    socket.once("timeout", () => (socket.destroy(), resolve(false)));
    socket.once("error", () => resolve(false));
  });
}

/** Fails fast with an actionable message when the integration stack is not running. */
export default async function setup(): Promise<void> {
  const down: string[] = [];
  for (const service of services) if (!(await reachable(service.url))) down.push(`${service.name} at ${service.url}`);
  if (down.length > 0) {
    throw new Error(
      `Integration services unreachable: ${down.join(", ")}. Start them with \`npm run test:integration:up\`.`,
    );
  }
}
