import { expect, test } from "@playwright/test";

import { AUTH_TOKEN_KEY, authCookieName } from "../src/lib/auth-cookie";

test("login submits credentials and persists the issued session token", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  const issuedToken = "issued-after-login";
  const loginRequests: { username?: string; password?: string }[] = [];

  // Playwright 按注册的逆序匹配路由，兜底路由必须先注册。
  await page.route("**/api/**", (route) => route.fulfill({ json: {} }));
  await page.route("**/api/auth/status", (route) => route.fulfill({ json: { initialized: true } }));
  await page.route("**/api/auth/login", async (route) => {
    if (route.request().method() !== "POST") {
      await route.fulfill({ status: 405, json: {} });
      return;
    }
    loginRequests.push(route.request().postDataJSON() as { username?: string; password?: string });
    await route.fulfill({ json: { token: issuedToken } });
  });

  await page.goto("/login");
  const username = page.getByLabel("用户名");
  const password = page.getByLabel("密码");
  const submit = page.getByRole("button", { name: "登录", exact: true });

  await expect(username).toHaveValue("ARTEX");
  await expect(submit).toBeDisabled();
  await password.fill("synthetic-password");
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect.poll(() => loginRequests).toEqual([{ username: "ARTEX", password: "synthetic-password" }]);
  await expect(page).toHaveURL(/\/function\/tasks$/);
  expect(await page.evaluate((key) => localStorage.getItem(key), AUTH_TOKEN_KEY)).toBe(issuedToken);
  const cookies = await context.cookies();
  expect(cookies.find((cookie) => cookie.name === authCookieName(new URL(baseURL).port))?.value).toBe(issuedToken);
});
