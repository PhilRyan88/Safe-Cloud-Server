const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  email: { type: String, unique: true },
  password: String,
  twoFactorSecret: { type: String },
  tempTwoFactorSecret: { type: String },
  isTwoFactorEnabled: { type: Boolean, default: false },
  devices: [
    {
      deviceHash: String,
      deviceName: String,
      revoked: { type: Boolean, default: false }
    }
  ]
});

module.exports = mongoose.model("User", userSchema);
