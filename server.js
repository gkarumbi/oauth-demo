require("dotenv").config();
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const https = require("https");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Config ──────────────────────────────────────────────────────────────────
const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID;
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET;
const GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
const GITHUB_API_URL = "https://api.github.com/user";
const REDIRECT_URI = `http://localhost:${PORT}/callback`;

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, "public")));
app.use(
  session({
    secret: process.env.SESSION_SECRET || "dev-secret-change-in-production",
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false, maxAge: 10 * 60 * 1000 }, // 10 min
  })
);

// ─── Helpers ──────────────────────────────────────────────────────────────────

// Simple promisified HTTPS request
function httpsRequest(url, options = {}, body = null) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const reqOptions = {
      hostname: parsed.hostname,
      path: parsed.pathname + parsed.search,
      method: options.method || "GET",
      headers: options.headers || {},
    };

    const req = https.request(reqOptions, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        } catch {
          resolve({ status: res.statusCode, body: data });
        }
      });
    });

    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// Step 1 — Show status / home page data as JSON for the frontend to consume
app.get("/status", (req, res) => {
  res.json({
    configured: !!(GITHUB_CLIENT_ID && GITHUB_CLIENT_SECRET),
    loggedIn: !!req.session.user,
    user: req.session.user || null,
    lastFlow: req.session.lastFlow || null,
  });
});

// Step 2 — Start the OAuth flow
// OAUTH STEP 1: Redirect the user to the Authorization Server (GitHub)
app.get("/login", (req, res) => {
  if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
    return res.redirect("/?error=not_configured");
  }

  // Generate a random `state` to protect against CSRF attacks.
  // We store it in the session and verify it when GitHub redirects back.
  const state = crypto.randomBytes(16).toString("hex");
  req.session.oauthState = state;

  // Log this step for the educational UI
  req.session.lastFlow = {
    steps: [
      {
        step: 1,
        title: "Redirect to Authorization Server",
        description:
          "Your app redirected the user to GitHub with a state parameter to prevent CSRF attacks.",
        params: {
          client_id: GITHUB_CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope: "read:user user:email",
          state: state,
          response_type: "code",
        },
      },
    ],
    startedAt: new Date().toISOString(),
  };

  // Build the authorization URL
  const params = new URLSearchParams({
    client_id: GITHUB_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: "read:user user:email",
    state: state,
    response_type: "code",
  });

  const authUrl = `${GITHUB_AUTHORIZE_URL}?${params.toString()}`;
  res.redirect(authUrl);
});

// Step 3 — GitHub redirects back here with ?code=...&state=...
// OAUTH STEP 2: Authorization Server redirected back with an Authorization Code
app.get("/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    req.session.lastFlow = req.session.lastFlow || { steps: [] };
    req.session.lastFlow.steps.push({
      step: 2,
      title: "Callback Received — User Denied",
      description: "The user denied the authorization request.",
      error: error,
    });
    return res.redirect("/?error=access_denied");
  }

  // Verify state to prevent CSRF
  if (!state || state !== req.session.oauthState) {
    return res.redirect("/?error=state_mismatch");
  }
  delete req.session.oauthState;

  req.session.lastFlow = req.session.lastFlow || { steps: [] };
  req.session.lastFlow.steps.push({
    step: 2,
    title: "Callback: Authorization Code Received",
    description:
      "GitHub redirected back to your app with a short-lived authorization code. The state matched, so CSRF check passed.",
    received: {
      code: code.substring(0, 8) + "...(truncated for security)",
      state: state,
    },
  });

  // OAUTH STEP 3: Exchange the Authorization Code for an Access Token
  // This happens server-to-server — the client_secret is never exposed to the browser
  let tokenData;
  try {
    const tokenBody = new URLSearchParams({
      client_id: GITHUB_CLIENT_ID,
      client_secret: GITHUB_CLIENT_SECRET,
      code: code,
      redirect_uri: REDIRECT_URI,
    }).toString();

    const tokenRes = await httpsRequest(
      GITHUB_TOKEN_URL,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
          "Content-Length": Buffer.byteLength(tokenBody),
        },
      },
      tokenBody
    );

    tokenData = tokenRes.body;
  } catch (err) {
    return res.redirect("/?error=token_exchange_failed");
  }

  if (tokenData.error || !tokenData.access_token) {
    return res.redirect("/?error=token_error&detail=" + (tokenData.error || "no_token"));
  }

  req.session.lastFlow.steps.push({
    step: 3,
    title: "Token Exchange: Code → Access Token",
    description:
      "Your server sent the code + client_secret to GitHub server-to-server. GitHub returned an access token. The client_secret never touches the browser.",
    received: {
      token_type: tokenData.token_type,
      scope: tokenData.scope,
      access_token: tokenData.access_token.substring(0, 6) + "...(truncated for security)",
    },
  });

  // OAUTH STEP 4: Use the Access Token to call the Resource Server (GitHub API)
  let userData;
  try {
    const userRes = await httpsRequest(GITHUB_API_URL, {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        "User-Agent": "oauth-demo-app",
        Accept: "application/json",
      },
    });
    userData = userRes.body;
  } catch (err) {
    return res.redirect("/?error=api_call_failed");
  }

  req.session.lastFlow.steps.push({
    step: 4,
    title: "Resource Access: Fetch User Profile",
    description:
      "Your app used the access token as a Bearer token to call the GitHub API and retrieve the user's profile data.",
    endpoint: GITHUB_API_URL,
    dataReceived: ["login", "name", "email", "avatar_url", "public_repos", "followers"],
  });

  // Store user in session
  req.session.user = {
    login: userData.login,
    name: userData.name,
    email: userData.email,
    avatar_url: userData.avatar_url,
    public_repos: userData.public_repos,
    followers: userData.followers,
    bio: userData.bio,
    location: userData.location,
    html_url: userData.html_url,
  };

  req.session.lastFlow.completedAt = new Date().toISOString();
  res.redirect("/?success=true");
});

// Logout
app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

// ─── Start ────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n  OAuth Demo running at http://localhost:${PORT}\n`);
  if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
    console.log("  ⚠  No credentials found. Copy .env.example to .env and add your GitHub OAuth app credentials.");
    console.log("  Create one at: https://github.com/settings/developers\n");
  }
});
