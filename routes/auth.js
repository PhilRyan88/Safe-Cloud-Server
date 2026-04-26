const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const authMiddleware = require("../middleware/authMiddleware");
const speakeasy = require("speakeasy");
const qrcode = require("qrcode");

const router = express.Router();

router.post("/register", async (req, res) => {
  try {
    const { email, password, deviceHash, deviceName } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    const hashedPwd = await bcrypt.hash(password, 10);

    const user = new User({
      email,
      password: hashedPwd,
      devices: [{ deviceHash, deviceName }]
    });

    await user.save();
    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    console.error("Registration Error:", err);
    res.status(500).json({ message: "Registration failed due to server error" });
  }
});


router.post("/login", async (req, res) => {
  const { email, password, deviceHash, deviceName } = req.body;

  const user = await User.findOne({ email });
  if (!user)
    return res.status(401).json({ message: "User not found" });

  const validPwd = await bcrypt.compare(password, user.password);
  if (!validPwd)
    return res.status(401).json({ message: "Invalid password" });

  if (user.isTwoFactorEnabled) {
    return res.json({ requires2FA: true, userId: user._id });
  }

  const deviceIndex = user.devices.findIndex(d => d.deviceHash === deviceHash);

  if (deviceIndex !== -1) {
    if (user.devices[deviceIndex].revoked) {
      return res.status(403).json({
        message: "This device has been revoked. Contact support or use another device."
      });
    }

    if (deviceName) {
        user.devices[deviceIndex].deviceName = deviceName;
        await user.save();
    }
  } else {
    
    user.devices.push({ deviceHash, deviceName, revoked: false });
    await user.save();
  }

  const token = jwt.sign(
    { id: user._id, deviceHash }, // Include deviceHash in token
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ token });
});

router.get("/devices", authMiddleware, async (req, res) => {
  const user = await User.findById(req.user.id).select("devices email");

  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  res.json(user.devices);
});


router.post("/revoke-device", authMiddleware, async (req, res) => {
  const { deviceHash } = req.body; // userId comes from token
  const userId = req.user.id;

  await User.updateOne(
    { _id: userId, "devices.deviceHash": deviceHash },
    { $set: { "devices.$.revoked": true } }
  );

  res.json({ message: "Device revoked successfully" });
});


router.post("/grant-device", authMiddleware, async (req, res) => {
  const { deviceHash } = req.body;
  const userId = req.user.id;

  await User.updateOne(
    { _id: userId, "devices.deviceHash": deviceHash },
    { $set: { "devices.$.revoked": false } }
  );

  res.json({ message: "Device access granted successfully" });
});

router.post("/verify-login-2fa", async (req, res) => {
  const { userId, token, deviceHash, deviceName } = req.body;
  const user = await User.findById(userId);
  
  if (!user) return res.status(404).json({ message: "User not found" });

  const verified = speakeasy.totp.verify({
    secret: user.twoFactorSecret,
    encoding: "base32",
    token: token
  });

  if (!verified) {
    return res.status(400).json({ message: "Invalid 2FA token. Please try again." });
  }

  const deviceIndex = user.devices.findIndex(d => d.deviceHash === deviceHash);

  if (deviceIndex !== -1) {
    if (user.devices[deviceIndex].revoked) {
      return res.status(403).json({
        message: "This device has been revoked. Contact support or use another device."
      });
    }

    if (deviceName) {
        user.devices[deviceIndex].deviceName = deviceName;
        await user.save();
    }
  } else {
    user.devices.push({ deviceHash, deviceName, revoked: false });
    await user.save();
  }

  const jwtToken = jwt.sign(
    { id: user._id, deviceHash },
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ token: jwtToken });
});

router.post("/setup-2fa", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ message: "User not found" });

    const secret = speakeasy.generateSecret({ name: `CloudSafe (${user.email})` });
    
    user.tempTwoFactorSecret = secret.base32;
    await user.save();

    const qrCodeUrl = await qrcode.toDataURL(secret.otpauth_url);

    res.json({ qrCodeUrl, secret: secret.base32 });
  } catch (err) {
    console.error("2FA Setup Error:", err);
    res.status(500).json({ message: "Error setting up 2FA" });
  }
});

router.post("/verify-setup-2fa", authMiddleware, async (req, res) => {
  try {
    const { token } = req.body;
    const user = await User.findById(req.user.id);
    
    if (!user) return res.status(404).json({ message: "User not found" });

    const secretToVerify = user.tempTwoFactorSecret || user.twoFactorSecret;
    if (!secretToVerify) {
        return res.status(400).json({ message: "No 2FA setup in progress." });
    }

    const verified = speakeasy.totp.verify({
      secret: secretToVerify,
      encoding: "base32",
      token: token
    });

    if (verified) {
      user.isTwoFactorEnabled = true;
      if (user.tempTwoFactorSecret) {
        user.twoFactorSecret = user.tempTwoFactorSecret;
        user.tempTwoFactorSecret = undefined;
      }
      await user.save();
      res.json({ message: "2FA enabled successfully" });
    } else {
      res.status(400).json({ message: "Invalid 2FA token. Setup failed." });
    }
  } catch (err) {
    console.error("2FA Verify Setup Error:", err);
    res.status(500).json({ message: "Error verifying 2FA" });
  }
});

module.exports = router;
