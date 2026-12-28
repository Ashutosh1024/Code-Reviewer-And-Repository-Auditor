const express = require("express");
const router = express.Router();
const handleUpload = require("../middleware/upload");
const {
  uploadFiles,
  getFileContent,
  getFileAnalysis,
} = require("../controllers/uploadController");

router.post("/", handleUpload, uploadFiles);
router.get("/:filename/content", getFileContent);
router.get("/:filename/analysis", getFileAnalysis);

module.exports = router;
