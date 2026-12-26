const test = require("node:test");
const assert = require("node:assert/strict");

const {
    registerSessionRoutes
} = require("../session-api");

function createResponse() {
    return {
        headers: {},
        statusCode: 200,
        set(name, value) {
            this.headers[name] = value;
            return this;
        },
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(value) {
            this.body = value;
            return this;
        }
    };
}

test("retries a transient Supabase failure before saving session credentials", async () => {
    const originalFetch = global.fetch;
    const originalEnv = {
        SUPABASE_URL: process.env.SUPABASE_URL,
        SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
        SESSION_ENCRYPTION_KEY: process.env.SESSION_ENCRYPTION_KEY
    };

    process.env.SUPABASE_URL = "https://supabase.example.test";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "test-service-role-key";
    process.env.SESSION_ENCRYPTION_KEY = "a".repeat(64);

    let credentialSaveAttempts = 0;
    const calls = [];

    global.fetch = async (url, options = {}) => {
        calls.push({ url, method: options.method || "GET" });

        if (String(url).includes("/whatsapp_sessions?") && (options.method || "GET") !== "PATCH") {
            return new Response(JSON.stringify([{
                id: "00000000-0000-4000-8000-000000000001",
                session_code: "Blix-xer:0123456789",
                status: "connected",
                session_id_delivered: true,
                encrypted_creds: "test"
            }]), {
                status: 200,
                headers: { "content-type": "application/json" }
            });
        }

        if (String(url).includes("/whatsapp_sessions?") && options.method === "PATCH") {
            credentialSaveAttempts++;
            if (credentialSaveAttempts === 1) {
                return new Response("temporarily unavailable", { status: 503 });
            }
            return new Response(null, { status: 204 });
        }

        if (options.method === "PATCH") {
            credentialSaveAttempts++;
            if (credentialSaveAttempts === 1) {
                return new Response("temporarily unavailable", { status: 503 });
            }
            return new Response(null, { status: 204 });
        }

        throw new Error("Unexpected test request");
    };

    try {
        const routes = new Map();
        const app = {
            post(path, ...handlers) {
                routes.set(path, handlers[handlers.length - 1]);
            }
        };
        registerSessionRoutes(app);

        const handler = routes.get("/api/session/creds");
        assert.equal(typeof handler, "function");

        const req = {
            body: { creds: JSON.stringify({ registered: true }) },
            get(name) {
                return name.toLowerCase() === "authorization"
                    ? "Bearer Blix-xer:0123456789"
                    : "";
            }
        };
        const res = createResponse();

        await handler(req, res);

        assert.equal(res.statusCode, 200);
        assert.deepEqual(res.body, { status: true });
        assert.equal(credentialSaveAttempts, 2);
        assert.equal(calls.length, 3);
    } finally {
        global.fetch = originalFetch;
        for (const [key, value] of Object.entries(originalEnv)) {
            if (value === undefined) delete process.env[key];
            else process.env[key] = value;
        }
    }
});
