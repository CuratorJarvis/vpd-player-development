import { createClient } from "npm:@supabase/supabase-js@2";
import { withSupabase } from "npm:@supabase/server@1";

const allowedOrigin = "https://curatorjarvis.github.io";
const corsHeaders = {
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Headers": "apikey, x-client-info, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function json(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function hex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return hex(new Uint8Array(digest));
}

function getSecretKey() {
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;

  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (!raw) return null;
  try {
    const keys = JSON.parse(raw);
    return typeof keys.default === "string" ? keys.default : null;
  } catch {
    return null;
  }
}

const handler = withSupabase({ auth: "publishable" }, async (req: Request) => {
  if (req.method !== "POST") return json({ success: false, message: "Request not supported." }, 405);

  const origin = req.headers.get("origin");
  if (origin !== allowedOrigin) {
    return json({ success: false, message: "Request not allowed." }, 403);
  }

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "Enter your username, recovery code and new password." }, 400);
  }

  const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
  const recoveryCode = typeof body.recovery_code === "string" ? body.recovery_code.trim().toLowerCase() : "";
  const newPassword = typeof body.new_password === "string" ? body.new_password : "";

  if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)
      || !/^[a-f0-9]{64}$/.test(recoveryCode)
      || newPassword.length < 8
      || newPassword.length > 128) {
    return json({ success: false, message: "We couldn't verify those recovery details. Check them or ask your coach for a new recovery code." }, 400);
  }

  const url = Deno.env.get("SUPABASE_URL");
  const secretKey = getSecretKey();
  if (!url || !secretKey) {
    console.error("VPD account recovery is missing server configuration.");
    return json({ success: false, message: "Account recovery is temporarily unavailable. Contact your VPD coach." }, 503);
  }

  const admin = createClient(url, secretKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  const reservationId = crypto.randomUUID();
  const codeHash = await sha256(recoveryCode);
  const { data: userId, error: reserveError } = await admin.rpc("vpd_reserve_password_recovery", {
    p_username: username,
    p_code_hash: codeHash,
    p_reservation_id: reservationId,
  });

  if (reserveError || typeof userId !== "string") {
    if (reserveError) console.error("VPD recovery reservation failed:", reserveError.message);
    return json({ success: false, message: "We couldn't verify those recovery details. Check them or ask your coach for a new recovery code." }, 400);
  }

  const { error: passwordError } = await admin.auth.admin.updateUserById(userId, { password: newPassword });
  if (passwordError) {
    await admin.rpc("vpd_release_password_recovery", {
      p_user_id: userId,
      p_reservation_id: reservationId,
    });
    console.error("VPD password update failed:", passwordError.message);
    return json({ success: false, message: "The password could not be updated. Please try again." }, 400);
  }

  const { data: completed, error: completeError } = await admin.rpc("vpd_complete_password_recovery", {
    p_user_id: userId,
    p_reservation_id: reservationId,
  });

  if (completeError || completed !== true) {
    // Leave the reservation in place rather than releasing a code after the
    // password changed. It automatically becomes retryable after 10 minutes.
    console.error("VPD recovery token finalization needs attention.");
    return json({
      success: true,
      message: "Your password was updated. Sign in, then generate a fresh recovery code in your profile.",
    });
  }

  return json({
    success: true,
    message: "Your password has been updated. Sign in with your new password, then generate a fresh recovery code.",
  });
});

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  return handler(req);
});
