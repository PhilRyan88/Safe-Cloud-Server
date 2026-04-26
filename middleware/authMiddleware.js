const jwt = require("jsonwebtoken");
const User = require("../models/User");

const authMiddleware = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "No token provided" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Verify device status in DB
    const user = await User.findById(decoded.id);
    if (!user) {
      return res.status(401).json({ message: "User not found" });
    }

    const currentDevice = user.devices.find(
      (d) => d.deviceHash === decoded.deviceHash
    );

    if (!currentDevice) {
      return res.status(403).json({ message: "Device not recognized" });
    }

    if (currentDevice.revoked) {
      return res.status(403).json({ message: "Device access revoked" });
    }

    req.user = decoded;
    next();
  } catch (error) {
    console.error("Auth Error:", error);
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};

module.exports = authMiddleware;
