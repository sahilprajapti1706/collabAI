const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const requestLogger = require("./middleware/logger");
const authMiddleware = require("./middleware/auth");
const { generateToken } = require("./utils/tokenGenerator");

const app = express();
const PORT = process.env.PORT || 3000;

// Session storage (in-memory)
const loginSessions = {};
const otpStore = {};

// Middleware
app.use(requestLogger);
app.use(express.json());
app.use(cookieParser());

// Error handler for malformed JSON
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    console.error(`[DEBUG] Bad JSON received: ${err.message}`);
    return res.status(400).json({ error: "Invalid JSON format" });
  }
  next();
});


app.get("/", (req, res) => {
  res.json({
    challenge: "Complete the Authentication Flow",
    instruction:
      "Complete the authentication flow and obtain a valid access token.",
  });
});

// CHANGE 1: /auth/login endpoint
app.post("/auth/login", (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    // Generate session and OTP
    const loginSessionId = Math.random().toString(36).substring(7);
    const otp = Math.floor(100000 + Math.random() * 900000); // 6-digit OTP

    console.log(loginSessionId, otp)

    // Store session with 2-minute expiry
    loginSessions[loginSessionId] = {
      email,
      password,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60 * 60 * 1000, // 1 hour for debugging
    };

    // Store OTP
    otpStore[loginSessionId] = otp;

    console.log(`[OTP] Session ${loginSessionId} generated: ${otp}`);

    return res.status(200).json({
      message: "OTP sent",
      loginSessionId,
    });
  } catch (error) {
    return res.status(500).json({
      status: "error",
      message: "Login failed",
    });
  }
});

app.post("/auth/verify-otp", (req, res) => {
  try {
    const { loginSessionId, otp } = req.body;

    if (!loginSessionId || !otp) {
      return res
        .status(400)
        .json({ error: "loginSessionId and otp required" });
    }

    const session = loginSessions[loginSessionId];

    if (!session) {
      return res.status(401).json({ error: "Invalid session" });
    }

    const now = Date.now();
    if (now > session.expiresAt) {
      console.log(`[DEBUG] Session ${loginSessionId} expired. Now: ${now}, Expires: ${session.expiresAt}`);
      return res.status(401).json({ error: "Session expired" });
    }

    if (parseInt(otp) !== otpStore[loginSessionId]) {
      return res.status(401).json({ error: "Invalid OTP" });
    }

    // Extend session expiry to 1 hour from now
    session.expiresAt = Date.now() + 60 * 60 * 1000;

    res.cookie("session_token", loginSessionId, {
      httpOnly: false,
      secure: false,
      maxAge: 60 * 60 * 1000,
      path: '/'
    });

    delete otpStore[loginSessionId];

    return res.status(200).json({
      message: "OTP verified",
      sessionId: loginSessionId,
    });
  } catch (error) {
    return res.status(500).json({
      status: "error",
      message: "OTP verification failed",
    });
  }
});

app.post("/auth/token", (req, res) => {
  try {
    const sessionToken = req.cookies.session_token;

    if (!sessionToken) {
      return res
        .status(401)
        .json({ error: "Unauthorized - session cookie missing" });
    }

    const session = loginSessions[sessionToken];

    if (!session) {
      return res.status(401).json({ error: "Invalid session" });
    }

    const now = Date.now();
    if (now > session.expiresAt) {
      console.log(`[DEBUG] /auth/token failed: Session ${sessionToken} expired. Now: ${now}, Expires: ${session.expiresAt}`);
      return res.status(401).json({ error: "Session expired" });
    }

    // Generate JWT
    const secret = process.env.JWT_SECRET || "default-secret-key";

    const accessToken = jwt.sign(
      {
        email: session.email,
        sessionId: sessionToken,
      },
      secret,
      {
        expiresIn: "15m",
      }
    );

    return res.status(200).json({
      access_token: accessToken,
      expires_in: 900,
    });
  } catch (error) {
    return res.status(500).json({
      status: "error",
      message: "Token generation failed",
    });
  }
});

// Protected route example
app.get("/protected", authMiddleware, (req, res) => {
  return res.json({
    message: "Access granted",
    user: req.user,
    success_flag: `FLAG-${Buffer.from(req.user.email + "_COMPLETED_ASSIGNMENT").toString('base64')}`,
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
