const express = require("express");
const multer = require("multer");
const authMiddleware = require("../middleware/authMiddleware");
const { encryptBuffer, decryptBuffer } = require("../utils/cryptoUtil");
const supabase = require("../supabase");
const File = require("../models/File");

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage() });

/* ==============================
   GET ALL FILES
============================== */
router.get("/", authMiddleware, async (req, res) => {
  try {
    const files = await File.find({ user: req.user.id }).sort({ createdAt: -1 });
    res.json(files);
  } catch (err) {
    res.status(500).json({ message: "Failed to fetch files", error: err.message });
  }
});

/* ==============================
   ENCRYPT + UPLOAD (SUPABASE)
============================== */
router.post(
  "/upload",
  authMiddleware,
  upload.single("file"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ message: "No file uploaded" });
      }

      // 🔐 Encrypt file
      const { iv, encryptedData } = encryptBuffer(req.file.buffer);

      const filename = `${Date.now()}-${req.file.originalname}`;

      // ☁️ Upload encrypted data to Supabase
      const { error } = await supabase.storage
        .from("encrypted-files")
        .upload(`encrypted/${filename}`, encryptedData, {
          contentType: "application/octet-stream",
        });

      if (error) {
        return res.status(500).json({
          message: "Cloud upload failed",
          error: error.message,
        });
      }

      // 💾 Save metadata to MongoDB
      const newFile = new File({
        user: req.user.id,
        originalName: req.file.originalname,
        storedName: filename,
        mimeType: req.file.mimetype,
        size: req.file.size,
        iv: iv.toString("hex"), 
      });

      await newFile.save();

      res.status(201).json({
        message: "File uploaded successfully",
        file: newFile,
      });
    } catch (err) {
      console.error(err);
      res.status(500).json({
        message: "Upload failed",
        error: err.message,
      });
    }
  }
);

/* ==============================
   DOWNLOAD + DECRYPT
============================== */
router.get(
  "/download/:id",
  authMiddleware,
  async (req, res) => {
    try {
      const file = await File.findOne({ _id: req.params.id, user: req.user.id });

      if (!file) {
        return res.status(404).json({ message: "File not found" });
      }

      // ☁️ Download encrypted file from Supabase
      const { data, error } = await supabase.storage
        .from("encrypted-files")
        .download(`encrypted/${file.storedName}`);

      if (error || !data) {
        return res.status(404).json({
          message: "Encrypted file not found in cloud",
        });
      }

      // Convert Blob → Buffer
      const encryptedBuffer = Buffer.from(await data.arrayBuffer());

      // 🔓 Decrypt
      const decryptedData = decryptBuffer(encryptedBuffer, file.iv);

      // Send original file
      res.setHeader(
        "Content-Disposition",
        `attachment; filename=${file.originalName}`
      );
      res.setHeader("Content-Type", file.mimeType || "application/octet-stream");
      res.send(decryptedData);
    } catch (err) {
      console.error(err);
      res.status(500).json({
        message: "Download or decryption failed",
        error: err.message,
      });
    }
  }
);

/* ==============================
   DELETE FILE
============================== */
router.delete("/:id", authMiddleware, async (req, res) => {
  try {
    const file = await File.findOne({ _id: req.params.id, user: req.user.id });

    if (!file) {
      return res.status(404).json({ message: "File not found" });
    }

    // ☁️ Delete from Supabase
    const { error } = await supabase.storage
      .from("encrypted-files")
      .remove([`encrypted/${file.storedName}`]);
    
    if (error) {
      console.error("Supabase delete error:", error);
    }

    // 💾 Delete from MongoDB
    await File.deleteOne({ _id: req.params.id });

    res.json({ message: "File deleted successfully" });
  } catch (err) {
    res.status(500).json({ message: "Delete failed", error: err.message });
  }
});

module.exports = router;
