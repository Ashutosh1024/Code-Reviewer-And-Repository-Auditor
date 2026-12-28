const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { isAllowedExtension } = require("../config/supportedExtensions");

const uploadDir = path.join(__dirname, "../../uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const uniqueName = `${crypto.randomUUID()}${ext}`;
    cb(null, uniqueName);
  },
});

const fileFilter = (req, file, cb) => {
  const ext = path.extname(file.originalname).toLowerCase();
  if (!isAllowedExtension(ext)) {
    const error = new Error(
      `Unsupported file type: ${ext || "unknown"}. Only supported programming languages, configuration/documentation formats, and .txt files are allowed.`
    );
    error.code = "INVALID_FILE_TYPE";
    return cb(error, false);
  }
  cb(null, true);
};

const upload = multer({
  storage,
  preservePath: true,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5 MB per file
    files: 20, // Max 20 files per request
  },
  fileFilter,
});

// Middleware wrapper to handle Multer errors and return clean JSON
const handleUpload = (req, res, next) => {
  upload.array("files", 20)(req, res, (err) => {
    if (err) {
      if (err instanceof multer.MulterError) {
        if (err.code === "LIMIT_FILE_SIZE") {
          return res.status(400).json({
            success: false,
            error: "File size exceeds limit of 5 MB.",
          });
        }
        if (err.code === "LIMIT_FILE_COUNT") {
          return res.status(400).json({
            success: false,
            error: "Too many files uploaded. Maximum is 20 files.",
          });
        }
        return res.status(400).json({
          success: false,
          error: `Upload error: ${err.message}`,
        });
      }
      if (err.code === "INVALID_FILE_TYPE") {
        return res.status(400).json({
          success: false,
          error: err.message,
        });
      }
      return res.status(400).json({
        success: false,
        error: err.message || "An error occurred during upload.",
      });
    }
    next();
  });
};

module.exports = handleUpload;
