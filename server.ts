import express from "express";
import path from "path";
import { createServer as createViteServer } from "vite";
import admin from "firebase-admin";
import dotenv from "dotenv";

dotenv.config();

if (!admin.apps.length) {
  try {
    admin.initializeApp({
      credential: admin.credential.applicationDefault(),
    });
  } catch (error) {
    console.error(
      "Firebase Admin initialization failed. Make sure GOOGLE_APPLICATION_CREDENTIALS is set if running outside GCP.",
      error,
    );
  }
}

const auth = admin.auth();

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // Helper to handle Auth errors
  const handleAuthError = (error: any, res: any) => {
    console.error("Firebase Auth Error:", error.message || error);
    if (error.code) console.error("Error Code:", error.code);

    const errorStr = (error.message || String(error)).toLowerCase();
    const errorCode = (error.code || "").toLowerCase();

    // Check for Identity Toolkit API related errors
    const isIdentityToolkit =
      errorStr.includes("identitytoolkit.googleapis.com") ||
      errorStr.includes("identitytoolkit");
    const isServiceDisabled =
      errorStr.includes("service_disabled") ||
      errorStr.includes("disabled") ||
      errorStr.includes("permission_denied") ||
      errorStr.includes("accessnotconfigured") ||
      errorStr.includes("has not been used");
    const isInternalError = errorCode === "auth/internal-error";

    if (isIdentityToolkit || (isInternalError && isServiceDisabled)) {
      return res.status(403).json({
        error:
          "فشل الوصول إلى خادم الهوية. يرجى تفعيل Identity Toolkit API في لوحة تحكم GCP.",
        details:
          error.message || "Identity Toolkit API is required but not enabled.",
        link: "https://console.developers.google.com/apis/api/identitytoolkit.googleapis.com/overview?project=627595055190",
        setupRequired: true,
      });
    }

    // Translation for common auth errors
    let arabicError = "حدث خطأ غير متوقع في نظام المصادقة";
    if (errorCode === "auth/email-already-exists")
      arabicError = "البريد الإلكتروني مستخدم مسبقاً";
    if (errorCode === "auth/invalid-password")
      arabicError = "كلمة المرور غير صالحة. يجب أن تكون 6 أحرف على الأقل.";
    if (errorCode === "auth/user-not-found") arabicError = "المستخدم غير موجود";
    if (errorCode === "auth/weak-password")
      arabicError = "كلمة المرور ضعيفة جداً";

    res.status(500).json({
      error: arabicError,
      originalError: error.message,
      code: error.code || "unknown",
    });
  };

  // API to delete user from Auth
  app.delete("/api/users/:uid", async (req, res) => {
    const { uid } = req.params;
    try {
      await auth.deleteUser(uid);
      res.json({ success: true, message: "User deleted from Firebase Auth" });
    } catch (error: any) {
      if (error.code === "auth/user-not-found") {
        return res.json({
          success: true,
          message: "User already gone from Auth",
        });
      }
      handleAuthError(error, res);
    }
  });

  // API to create user in Auth
  app.post("/api/users", async (req, res) => {
    const { email, password, displayName } = req.body;
    try {
      const userRecord = await auth.createUser({
        email,
        password,
        displayName,
        emailVerified: true,
      });
      res.json({ success: true, uid: userRecord.uid });
    } catch (error: any) {
      handleAuthError(error, res);
    }
  });

  // API to get user status from Auth
  app.get("/api/users/:uid/status", async (req, res) => {
    const { uid } = req.params;
    try {
      const userRecord = await auth.getUser(uid);
      res.json({
        success: true,
        exists: true,
        disabled: userRecord.disabled,
        email: userRecord.email,
        lastSignInTime: userRecord.metadata.lastSignInTime,
      });
    } catch (error: any) {
      if (error.code === "auth/user-not-found") {
        return res.json({ success: true, exists: false });
      }
      handleAuthError(error, res);
    }
  });

  // API to update user (email, displayName)
  app.patch("/api/users/:uid", async (req, res) => {
    const { uid } = req.params;
    const { email, displayName, disabled } = req.body;
    try {
      const updateData: any = {};
      if (email !== undefined) updateData.email = email;
      if (displayName !== undefined) updateData.displayName = displayName;
      if (disabled !== undefined) updateData.disabled = disabled;

      await auth.updateUser(uid, updateData);
      res.json({ success: true, message: "User updated successfully" });
    } catch (error: any) {
      handleAuthError(error, res);
    }
  });

  // API to update user password
  app.patch("/api/users/:uid/password", async (req, res) => {
    const { uid } = req.params;
    const { password } = req.body;
    try {
      await auth.updateUser(uid, { password });
      res.json({ success: true, message: "Password updated successfully" });
    } catch (error: any) {
      handleAuthError(error, res);
    }
  });

  // API Health check
  app.get("/api/health", (req, res) => {
    res.json({ status: "ok" });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
