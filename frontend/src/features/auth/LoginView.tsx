import { useEffect, useRef, useState, type FormEvent } from "react";
import { Lock } from "lucide-react";
import { useAuthSession } from "@/hooks/useAuthSession";
import { notificationText } from "@/lib/notifications";
import { BrandMark } from "@/components/shared/BrandMark";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";

export function LoginView() {
  const { login, loginReason } = useAuthSession();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const passRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setPassword("");
    setError(loginReason || "");
    const t = window.setTimeout(() => passRef.current?.focus(), 20);
    return () => window.clearTimeout(t);
  }, [loginReason]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(username, password);
      setPassword("");
    } catch (err) {
      setPassword("");
      setError(notificationText(err, "err"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      id="loginView"
      className="flex min-h-screen items-center justify-center bg-background px-4 py-8"
    >
      <Card className="w-full max-w-[380px] shadow-lg">
        <CardContent className="px-6 py-7">
          <div className="mb-1.5 flex justify-center">
            <BrandMark />
          </div>
          <p className="mb-6 text-center text-xs text-muted-foreground">
            安全登录您的节点控制面板
          </p>

          {error && (
            <div
              id="loginErr"
              role="alert"
              className="mb-4 rounded-md border border-[var(--status-err-border)] bg-[var(--status-err-bg)] px-3 py-2 text-xs text-[var(--status-err)]"
            >
              {error}
            </div>
          )}

          <form id="loginForm" onSubmit={handleSubmit} className="space-y-4">
            <div>
              <Label htmlFor="loginUser">管理员账号</Label>
              <Input
                id="loginUser"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
              />
            </div>
            <div>
              <Label htmlFor="loginPass">密码</Label>
              <Input
                ref={passRef}
                id="loginPass"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入管理员密码"
                autoComplete="current-password"
                required
              />
            </div>
            <Button
              id="loginSubmitBtn"
              type="submit"
              className="w-full"
              size="lg"
              disabled={submitting}
            >
              <Lock className="h-3.5 w-3.5" />
              {submitting ? "正在验证..." : "登录控制台"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
