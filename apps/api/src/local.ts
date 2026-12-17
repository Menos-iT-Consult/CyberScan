import { fastify } from "./server.js";

const port = Number(process.env.API_PORT ?? 4000);
await fastify.listen({ port, host: "0.0.0.0" });
