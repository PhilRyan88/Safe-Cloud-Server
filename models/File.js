const mongoose = require("mongoose");

const fileSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  originalName: { type: String, required: true },
  storedName: { type: String, required: true }, // Filename in Supabase
  mimeType: { type: String },
  size: { type: Number },
  iv: { type: String, required: true }, // For decryption
  createdAt: { type: Date, default: Date.now },
});

module.exports = mongoose.model("File", fileSchema);
