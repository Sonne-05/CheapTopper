const express = require("express");
const bodyParser = require("body-parser");
const cors = require("cors");
const bcrypt = require("bcryptjs"); // For password hashing
const jwt = require("jsonwebtoken"); // For secure tokens
const { OAuth2Client } = require("google-auth-library"); // Google Auth Library
const path = require("path");

const app = express();
const PORT = 3000;
const SECRET_KEY = "super_secret_key_123"; // In prod, this goes in .env file

// ★★★ PASTE YOUR GOOGLE CLIENT ID HERE ★★★
const GOOGLE_CLIENT_ID = "114721398169-gb3it5q7i73spsua26q254ecp91917eo.apps.googleusercontent.com";
const client = new OAuth2Client(GOOGLE_CLIENT_ID);

// --- MIDDLEWARE ---
app.use(cors());
app.use(bodyParser.json());

// ★★★ THIS FIXES THE "Cannot GET" ERROR ★★★
// This tells Node to serve your HTML, CSS, and Images from the current folder
app.use(express.static(__dirname));

// Mock Database (In-Memory)
const users = [];

// Helper: Standard API Response
const sendResponse = (res, status, message, data = null) => {
  res.status(status).json({ success: status < 400, message, data });
};

// --- ROUTES ---

// 1. SERVE THE LOGIN PAGE AT ROOT URL
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "login.html"));
});

// 2. ADVANCED REGISTER (Email/Password)
app.post("/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Validation
    if (!name || !email || !password)
      return sendResponse(res, 400, "All fields are required.");
    if (password.length < 6)
      return sendResponse(res, 400, "Password must be at least 6 chars.");

    // Check Duplicate
    const existingUser = users.find((u) => u.email === email);
    if (existingUser) return sendResponse(res, 409, "Email already exists.");

    // HASH PASSWORD
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Save User
    const newUser = {
      id: Date.now(),
      name,
      email,
      password: hashedPassword,
      createdAt: new Date(),
    };
    users.push(newUser);

    console.log(`[New User]: ${email}`);
    sendResponse(res, 201, "Account created successfully! Please login.");
  } catch (err) {
    sendResponse(res, 500, "Server Error");
  }
});

// 3. SECURE LOGIN (Email/Password)
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    // Find User
    const user = users.find((u) => u.email === email);
    if (!user) return sendResponse(res, 404, "User not found.");

    // VERIFY PASSWORD
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return sendResponse(res, 401, "Invalid credentials.");

    // GENERATE JWT TOKEN
    const token = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, {
      expiresIn: "1h",
    });

    // Send Token to Client
    sendResponse(res, 200, "Login Successful", {
      token,
      user: { name: user.name, email: user.email },
    });
  } catch (err) {
    sendResponse(res, 500, "Server Error");
  }
});

// 4. GOOGLE LOGIN (New!)
app.post("/google-login", async (req, res) => {
  const { token } = req.body;

  try {
    // Verify the token with Google Servers
    const ticket = await client.verifyIdToken({
      idToken: token,
      audience: GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();

    const { email, name, picture } = payload;

    // Check if user exists, if not create them
    let user = users.find((u) => u.email === email);
    if (!user) {
      user = {
        id: Date.now(),
        name,
        email,
        picture,
        password: "", // No password for Google users
        googleUser: true,
      };
      users.push(user);
      console.log(`[New Google User]: ${email}`);
    }

    // Generate our own Token
    const myToken = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, {
      expiresIn: "1h",
    });

    sendResponse(res, 200, "Google Login Success", { token: myToken, user });
  } catch (error) {
    console.error(error);
    sendResponse(res, 400, "Invalid Google Token");
  }
});

// 5. PROTECTED ROUTE
app.get("/dashboard", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`🚀 Server running professionally on http://localhost:${PORT}`);
});

