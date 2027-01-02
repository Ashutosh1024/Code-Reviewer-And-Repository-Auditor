const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const os = require("os");
const {
  isAllowedExtension,
  MAX_REPO_FILES,
  MAX_FILE_BYTES,
  MAX_ZIP_BYTES,
} = require("../config/supportedExtensions");

const uploadDir = path.join(__dirname, "../../uploads");
const zipTempDir = path.join(os.tmpdir(), "code-reviewer-zip-uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}
if (!fs.existsSync(zipTempDir)) {
  fs.mkdirSync(zipTempDir, { recursive: true });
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
    fileSize: MAX_FILE_BYTES, // 5 MB per file
    files: MAX_REPO_FILES, // Max 50 files per request
  },
  fileFilter,
});

// Middleware wrapper to handle Multer errors and return clean JSON
const handleUpload = (req, res, next) => {
  upload.array("files", MAX_REPO_FILES)(req, res, (err) => {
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
            error: `Too many files uploaded. Maximum is ${MAX_REPO_FILES} files.`,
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

const zipStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, zipTempDir);
  },
  filename: (req, file, cb) => {
    cb(null, `${crypto.randomUUID()}.zip`);
  },
});

const zipUpload = multer({
  storage: zipStorage,
  limits: {
    fileSize: MAX_ZIP_BYTES, // 25 MB compressed ZIP archive limit
    files: 1,
  },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    if (ext !== ".zip") {
      const error = new Error(`Unsupported archive type '${ext || "unknown"}'. Only .zip archives are allowed.`);
      error.code = "INVALID_ARCHIVE_TYPE";
      return cb(error, false);
    }
    cb(null, true);
  },
});

const handleZipUpload = (req, res, next) => {
  zipUpload.single("archive")(req, res, (err) => {
    if (err) {
      if (err instanceof multer.MulterError) {
        if (err.code === "LIMIT_FILE_SIZE") {
          return res.status(400).json({
            success: false,
            code: "LIMIT_ZIP_SIZE",
            error: "Archive size exceeds limit of 25 MB.",
          });
        }
        return res.status(400).json({
          success: false,
          error: `ZIP upload error: ${err.message}`,
        });
      }
      if (err.code === "INVALID_ARCHIVE_TYPE") {
        return res.status(400).json({
          success: false,
          code: err.code,
          error: err.message,
        });
      }
      return res.status(400).json({
        success: false,
        error: err.message || "An error occurred during ZIP upload.",
      });
    }
    next();
  });
};

module.exports = {
  handleUpload,
  handleZipUpload,
};
