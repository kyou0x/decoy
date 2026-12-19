// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { DecoyLogo } from "@/components/brand/decoy-logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { fetchMe, useLogin, useRegister, useSsoConfig } from "@/hooks/use-auth";
import { apiErrorMessage } from "@/lib/api";

const signInSchema = z.object({
  email: z.email("Enter a valid email"),
  password: z.string().min(1, "Enter your password"),
});

const signUpSchema = z.object({
  name: z.string().min(1, "Enter your name"),
  email: z.email("Enter a valid email"),
  password: z.string().min(8, "Use at least 8 characters"),
  organization_name: z.string().optional(),
});

function FieldError({ message }: { message?: string }) {
  if (!message) return null;
  return <p className="text-xs text-destructive">{message}</p>;
}

function AuthShell({
  title,
  subtitle,
  children,
  footer,
}: {
  title: string;
  subtitle: string;
  children: React.ReactNode;
  footer: React.ReactNode;
}) {
  return (
    <main className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-sm space-y-6">
        <div className="space-y-1 text-center">
          <div className="mb-4 flex items-center justify-center gap-2">
            <DecoyLogo className="size-10" />
            <span className="text-xl font-bold tracking-tight">Decoy</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          <p className="text-sm text-muted-foreground">{subtitle}</p>
        </div>
        {children}
        <p className="text-center text-sm text-muted-foreground">{footer}</p>
      </div>
    </main>
  );
}

function useRedirectToWorkspace() {
  const router = useRouter();
  const qc = useQueryClient();
  return async function go() {
    const me = await qc.fetchQuery({
      queryKey: ["me"],
      staleTime: 0,
      queryFn: fetchMe,
    });
    const ws = me.workspaces[0];
    router.push(ws ? `/workspaces/${ws.id}/overview` : "/");
  };
}

function SsoSignIn() {
  const sso = useSsoConfig();
  useEffect(() => {
    // The SSO callback redirects here with ?error=sso; the reason stays in the server log.
    if (new URLSearchParams(window.location.search).get("error") === "sso") {
      toast.error("Single sign-on failed. Contact your administrator.");
    }
  }, []);
  const providers = sso.data?.providers ?? [];
  if (providers.length === 0) return null;
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3 text-xs text-muted-foreground">
        <span className="h-px flex-1 bg-border" />
        or
        <span className="h-px flex-1 bg-border" />
      </div>
      {providers.map((p) => (
        <Button key={p.kind} asChild variant="outline" className="w-full">
          <a href={p.login_path}>Sign in with {p.name}</a>
        </Button>
      ))}
    </div>
  );
}

export function SignInForm() {
  const login = useLogin();
  const redirect = useRedirectToWorkspace();
  const form = useForm<z.infer<typeof signInSchema>>({
    resolver: zodResolver(signInSchema),
    defaultValues: { email: "", password: "" },
  });

  async function onSubmit(values: z.infer<typeof signInSchema>) {
    try {
      await login.mutateAsync(values);
      await redirect();
    } catch (e) {
      toast.error(apiErrorMessage(e));
    }
  }

  return (
    <AuthShell
      title="Sign in"
      subtitle="Welcome back to your deception workspace."
      footer={
        <>
          No account?{" "}
          <Link href="/sign-up" className="text-primary hover:underline">
            Sign up
          </Link>
        </>
      }
    >
      <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="email">Email</Label>
          <Input
            id="email"
            type="email"
            autoComplete="email"
            {...form.register("email")}
          />
          <FieldError message={form.formState.errors.email?.message} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="password">Password</Label>
          <Input
            id="password"
            type="password"
            autoComplete="current-password"
            {...form.register("password")}
          />
          <FieldError message={form.formState.errors.password?.message} />
        </div>
        <Button type="submit" className="w-full" disabled={login.isPending}>
          {login.isPending ? "Signing in..." : "Sign in"}
        </Button>
      </form>
      <SsoSignIn />
    </AuthShell>
  );
}

export function SignUpForm() {
  const register = useRegister();
  const login = useLogin();
  const redirect = useRedirectToWorkspace();
  const form = useForm<z.infer<typeof signUpSchema>>({
    resolver: zodResolver(signUpSchema),
    defaultValues: { name: "", email: "", password: "", organization_name: "" },
  });

  async function onSubmit(values: z.infer<typeof signUpSchema>) {
    try {
      await register.mutateAsync({
        ...values,
        organization_name: values.organization_name || null,
      });
      // Register sets the cookie; sign in again only if /auth/me is rejected.
      await redirect().catch(async () => {
        await login.mutateAsync({
          email: values.email,
          password: values.password,
        });
        await redirect();
      });
    } catch (e) {
      toast.error(apiErrorMessage(e));
    }
  }

  return (
    <AuthShell
      title="Create your account"
      subtitle="Start planting decoys in minutes."
      footer={
        <>
          Already have an account?{" "}
          <Link href="/sign-in" className="text-primary hover:underline">
            Sign in
          </Link>
        </>
      }
    >
      <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="name">Name</Label>
          <Input id="name" autoComplete="name" {...form.register("name")} />
          <FieldError message={form.formState.errors.name?.message} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="email">Email</Label>
          <Input
            id="email"
            type="email"
            autoComplete="email"
            {...form.register("email")}
          />
          <FieldError message={form.formState.errors.email?.message} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="password">Password</Label>
          <Input
            id="password"
            type="password"
            autoComplete="new-password"
            {...form.register("password")}
          />
          <FieldError message={form.formState.errors.password?.message} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="org">Organization (optional)</Label>
          <Input id="org" {...form.register("organization_name")} />
        </div>
        <Button type="submit" className="w-full" disabled={register.isPending}>
          {register.isPending ? "Creating account..." : "Create account"}
        </Button>
      </form>
    </AuthShell>
  );
}
