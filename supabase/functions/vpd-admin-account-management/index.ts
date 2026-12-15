import { withSupabase } from "npm:@supabase/server@1";

const allowedOrigin = "https://curatorjarvis.github.io";

function json(data: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function temporaryPassword() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";
  const bytes = crypto.getRandomValues(new Uint8Array(28));
  let password = "";
  for (const byte of bytes) password += alphabet[byte % alphabet.length];
  return password;
}

Deno.serve(withSupabase({ auth: "user" }, async (req: Request, ctx) => {
  if (req.method !== "POST") return json({ success: false, message: "Method not allowed." }, 405);
  if (req.headers.get("origin") !== allowedOrigin) {
    return json({ success: false, message: "Request not allowed." }, 403);
  }

  const adminId = ctx.userClaims?.id;
  if (!adminId) return json({ success: false, message: "Sign in with the administrator account." }, 401);

  const { data: administrator, error: adminLookupError } = await ctx.supabaseAdmin
    .from("profiles")
    .select("id,role")
    .eq("id", adminId)
    .maybeSingle();

  if (adminLookupError || administrator?.role !== "admin") {
    return json({ success: false, message: "Administrator access required." }, 403);
  }

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "Invalid request." }, 400);
  }

  if (body.action === "list_accounts") {
    const [profilesResult, studentsResult] = await Promise.all([
      ctx.supabaseAdmin
        .from("profiles")
        .select("id,username,full_name,role,created_at")
        .in("role", ["coach", "student"])
        .order("role", { ascending: true })
        .order("username", { ascending: true }),
      ctx.supabaseAdmin
        .from("students")
        .select("id,user_id,name,origin_city")
        .not("user_id", "is", null),
    ]);

    if (profilesResult.error || studentsResult.error) {
      console.error("VPD admin account list failed.");
      return json({ success: false, message: "Accounts could not be loaded. Refresh and try again." }, 500);
    }

    const playerByUser = new Map(
      (studentsResult.data || []).map((player) => [player.user_id, {
        id: player.id,
        name: player.name,
        origin_city: player.origin_city,
      }]),
    );

    const accounts = (profilesResult.data || []).map((account) => ({
      ...account,
      linked_player: playerByUser.get(account.id) || null,
    }));

    return json({ success: true, accounts });
  }

  if (body.action === "reset_password") {
    const targetId = typeof body.user_id === "string" ? body.user_id : "";
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(targetId)) {
      return json({ success: false, message: "Choose a valid account." }, 400);
    }
    if (targetId === adminId) {
      return json({ success: false, message: "Use the normal account recovery route for your administrator account." }, 400);
    }

    const { data: target, error: targetError } = await ctx.supabaseAdmin
      .from("profiles")
      .select("id,username,full_name,role")
      .eq("id", targetId)
      .maybeSingle();

    if (targetError || !target || !["coach", "student"].includes(target.role)) {
      return json({ success: false, message: "That coach or student account could not be found." }, 404);
    }

    const password = temporaryPassword();
    const { error: pendingError } = await ctx.supabaseAdmin.rpc("vpd_mark_admin_password_change", {
      p_user_id: target.id,
    });
    if (pendingError) {
      console.error("Could not prepare forced password change.");
      return json({ success: false, message: "The account reset could not be prepared. Try again." }, 500);
    }

    const { error: passwordError } = await ctx.supabaseAdmin.auth.admin.updateUserById(target.id, {
      password,
    });

    if (passwordError) {
      await ctx.supabaseAdmin.rpc("vpd_clear_admin_password_change", {
        p_user_id: target.id,
      });
      console.error("Admin account password reset failed:", passwordError.message);
      return json({ success: false, message: "The password could not be reset. Try again." }, 500);
    }

    return json({
      success: true,
      account: {
        id: target.id,
        username: target.username,
        full_name: target.full_name,
        role: target.role,
      },
      temporary_password: password,
      message: "Temporary password created. The user must choose a new password at their next sign-in.",
    });
  }

  return json({ success: false, message: "Unsupported administrator action." }, 400);
}));
