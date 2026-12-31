import { expect, test } from "@playwright/test";
test.use({ baseURL: "http://127.0.0.1:3101" });
test("searches a fixture catalog, scopes a category, and opens a tool by keyboard", async ({
  page,
}) => {
  await page.goto("/");
  const search = page.getByRole("searchbox", { name: "Search tools" });
  await search.fill("CHARACTERS  length");
  await expect(page.getByRole("link", { name: /Text Length/ })).toBeVisible();
  await search.fill("missing term");
  await expect(page.getByText("No tools match your search.")).toBeVisible();
  await page.getByRole("button", { name: "Clear search" }).click();
  await page.goto("/?category=dns");
  await search.fill("characters");
  await expect(page.getByText("No tools match your search.")).toBeVisible();
  await search.press("Control+k");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await search.blur();
  await page.keyboard.press("Control+k");
  const combo = page.getByRole("combobox", { name: "Find a tool" });
  await expect(combo).toBeFocused();
  await combo.press("ArrowDown");
  await expect(combo).toHaveAttribute(
    "aria-activedescendant",
    "palette-result-1",
  );
  await combo.fill("text CHARACTERS");
  const matches = page.getByRole("listbox", { name: "Tools" });
  await expect(matches.getByRole("option")).toHaveCount(1);
  await expect(
    matches.getByRole("option", { name: /Text Length/ }),
  ).toBeVisible();
  await combo.press("Enter");
  await expect(page).toHaveURL(/tools\/text-length$/);
  await expect(
    page.getByRole("heading", { name: "Text Length" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByText("Enter some text.")).toBeVisible();
  await page.getByLabel("Text", { exact: true }).fill("hello");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Run", exact: true }),
  ).toBeDisabled();
  await expect(page.getByText("5 characters")).toBeVisible();
  const downloadEvent = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download JSON" }).click();
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toBe("netscope-result.json");
  await page
    .getByRole("link", {
      name: "Cryptography and developer utilities",
      exact: true,
    })
    .last()
    .click();
  await expect(page).toHaveURL(/category=utilities/);
  await page.goBack();
  await expect(page).toHaveURL(/tools\/text-length$/);
});
