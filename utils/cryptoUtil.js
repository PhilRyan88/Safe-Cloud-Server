const crypto = require("crypto");

const algorithm = "aes-256-cbc";
const key = crypto
  .createHash("sha256") 
  .update(process.env.JWT_SECRET)
  .digest(); // 32 bytes key

const encryptBuffer = (buffer) => {
  const iv = crypto.randomBytes(16);

  const cipher = crypto.createCipheriv(algorithm, key, iv);
  const encrypted = Buffer.concat([
    cipher.update(buffer),
    cipher.final(),
  ]);

  return {
    iv: iv.toString("hex"),
    encryptedData: encrypted,
  };
};

const decryptBuffer = (encryptedData, iv) => {
  const decipher = crypto.createDecipheriv(
    algorithm,
    key,
    Buffer.from(iv, "hex")
  );

  return Buffer.concat([
    decipher.update(encryptedData),
    decipher.final(),
  ]);
};

module.exports = { encryptBuffer, decryptBuffer };
