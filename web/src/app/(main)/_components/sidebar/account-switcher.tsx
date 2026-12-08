"use client";

import { useState } from "react";

import { KeyRound, LogOut, UserRound } from "lucide-react";

import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { t } from "@/i18n";
import { api } from "@/lib/api";

import { ChangePasswordDialog } from "./change-password-dialog";

// Top-bar account menu (fork): the same Change password and Sign out as the
// sidebar profile menu, one click from the top right corner.
export function AccountSwitcher({
  user,
}: {
  readonly user: { readonly name: string; readonly email: string; readonly avatar: string; readonly role: string };
}) {
  const [pwOpen, setPwOpen] = useState(false);

  async function handleLogout() {
    // Server-side sign-out: revokes the session and clears the HttpOnly cookie.
    try {
      await api.logout();
      window.location.href = "/login";
    } catch {
      window.alert(t("Unable to sign out; please try again"));
    }
  }

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button type="button" className="rounded-lg" aria-label={user.name}>
            <Avatar className="size-8 rounded-lg">
              <AvatarImage src={user.avatar || undefined} alt={user.name} />
              <AvatarFallback className="rounded-lg">
                <UserRound className="size-4" />
              </AvatarFallback>
            </Avatar>
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent className="min-w-56 rounded-lg" side="bottom" align="end" sideOffset={4}>
          <DropdownMenuLabel className="grid text-sm leading-tight">
            <span className="truncate font-semibold">{user.name}</span>
            <span className="truncate font-normal text-muted-foreground text-xs">{user.email}</span>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => setPwOpen(true)}>
            <KeyRound />
            {t("Change password")}
          </DropdownMenuItem>
          <DropdownMenuItem onClick={handleLogout} className="text-destructive focus:text-destructive">
            <LogOut />
            {t("Sign out")}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} />
    </>
  );
}
