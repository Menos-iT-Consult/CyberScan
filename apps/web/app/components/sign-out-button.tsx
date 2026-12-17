"use client";

import { useRouter } from "next/navigation";
import { authClient } from "../../lib/auth-client";

export default function SignOutButton() {
  const router = useRouter();

  async function signOut() {
    const result = await authClient.signOut();
    if (result.error) {
      window.alert("Could not sign out. Please try again.");
      return;
    }
    router.replace("/login");
    router.refresh();
  }

  return (
    <button type="button" onClick={signOut} className="text-xs text-gray-500 hover:text-gray-100">
      Sign out
    </button>
  );
}
