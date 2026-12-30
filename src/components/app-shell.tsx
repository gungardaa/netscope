"use client";
import Image from "next/image";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState, type ReactNode } from "react";
import {
  BookOpen,
  Folder,
  LayoutGrid,
  Menu,
  MessageSquare,
  Search,
  Shield,
  Star,
  X,
} from "lucide-react";
import {
  categoryFrom,
  type CatalogItem,
  type Category,
} from "@/lib/tools/catalog";
import { toolCategories } from "@/lib/tools/registry";
import { categoryIcons } from "./catalog-icons";
import { Palette } from "./palette";
import { ThemeControl } from "./theme";

const pages = [
  { href: "/workspace", title: "Workspace", icon: Folder },
  { href: "/about", title: "About", icon: BookOpen },
  { href: "/privacy", title: "Privacy", icon: Shield },
  { href: "/feedback", title: "Feedback", icon: MessageSquare },
];

function Navigation({
  items,
  pathname,
  category,
  onSelect,
}: {
  items: CatalogItem[];
  pathname: string;
  category: Category | null;
  onSelect?: () => void;
}) {
  const current =
    items.find((item) => pathname === "/tools/" + item.slug)?.category ??
    (pathname === "/" ? category : null);
  const groups = Object.keys(toolCategories) as Category[];
  return (
    <nav aria-label="Main navigation">
      <div className="nav-group">
        <Link
          href="/"
          onClick={onSelect}
          aria-current={pathname === "/" && !current ? "page" : undefined}
        >
          <LayoutGrid />
          All tools
        </Link>
        <Link
          href="/favorites"
          prefetch={false}
          aria-current={pathname === "/favorites" ? "page" : undefined}
          onClick={onSelect}
        >
          <Star />
          Favorites
        </Link>
        {groups
          .filter((group) => items.some((item) => item.category === group))
          .map((group) => {
            const Icon = categoryIcons[group];
            return (
              <Link
                key={group}
                href={"/?category=" + group}
                aria-current={group === current ? "location" : undefined}
                onClick={onSelect}
              >
                <Icon />
                {toolCategories[group]}
              </Link>
            );
          })}
      </div>
      <div className="nav-group secondary">
        {pages.map(({ href, title, icon: Icon }) => (
          <Link
            key={href}
            href={href}
            prefetch={href === "/workspace" ? false : undefined}
            aria-current={pathname === href ? "page" : undefined}
            onClick={onSelect}
          >
            <Icon />
            {title}
          </Link>
        ))}
      </div>
    </nav>
  );
}
function CurrentNavigation(
  props: Omit<Parameters<typeof Navigation>[0], "category">,
) {
  return (
    <Navigation
      {...props}
      category={categoryFrom(useSearchParams().get("category"))}
    />
  );
}
function NavigationRegion(
  props: Omit<Parameters<typeof Navigation>[0], "category">,
) {
  return (
    <Suspense fallback={<Navigation {...props} category={null} />}>
      <CurrentNavigation {...props} />
    </Suspense>
  );
}
function FocusOnNavigation() {
  const pathname = usePathname();
  const params = useSearchParams();
  const location = pathname + "?" + params.toString();
  const previous = useRef(location);
  useEffect(() => {
    if (previous.current !== location) {
      previous.current = location;
      const heading = document.querySelector("main h1");
      if (heading instanceof HTMLElement) {
        heading.tabIndex = -1;
        heading.focus({ preventScroll: true });
      }
    }
  }, [location]);
  return null;
}
export function AppShell({
  items,
  children,
}: {
  items: CatalogItem[];
  children: ReactNode;
}) {
  const pathname = usePathname();
  const drawer = useRef<HTMLDialogElement>(null);
  const [palette, setPalette] = useState(false);
  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (
        !items.length ||
        e.repeat ||
        (!e.ctrlKey && !e.metaKey) ||
        e.key.toLowerCase() !== "k" ||
        document.querySelector("dialog[open]")
      )
        return;
      if (
        e.target instanceof Element &&
        e.target.closest("input,textarea,select,[contenteditable=true]")
      )
        return;
      e.preventDefault();
      setPalette(true);
    }
    const desktop = window.matchMedia("(min-width: 1024px)");
    function resize() {
      if (desktop.matches) drawer.current?.close();
    }
    desktop.addEventListener("change", resize);
    document.addEventListener("keydown", shortcut);
    return () => {
      desktop.removeEventListener("change", resize);
      document.removeEventListener("keydown", shortcut);
    };
  }, [items]);
  return (
    <>
      <a href="#content" className="skip">
        Skip to content
      </a>
      <header className="bar">
        <div className="brand-group">
          <button
            className="icon-btn drawer-trigger"
            aria-label="Open navigation"
            onClick={() => drawer.current?.showModal()}
          >
            <Menu />
          </button>
          <Link className="brand" href="/">
            <Image
              className="brand-mark"
              src="/icon.svg"
              width={28}
              height={28}
              alt=""
              unoptimized
            />
            NetScope
          </Link>
        </div>
        <div className="bar-actions">
          {items.length > 0 && pathname !== "/" && (
            <button
              className="icon-btn"
              aria-label="Search tools"
              onClick={() => setPalette(true)}
            >
              <Search size={18} />
            </button>
          )}
          <ThemeControl />
        </div>
      </header>
      <div className="shell">
        <aside className="sidebar">
          <NavigationRegion items={items} pathname={pathname} />
        </aside>
        <main id="content" tabIndex={-1} className="workspace">
          {children}
        </main>
      </div>
      <dialog
        ref={drawer}
        className="drawer"
        aria-label="Navigation"
        onClick={(e) => {
          if (e.target === drawer.current) drawer.current.close();
        }}
      >
        <div className="drawer-body">
          <div className="drawer-head">
            Navigation
            <button
              className="icon-btn"
              aria-label="Close navigation"
              onClick={() => drawer.current?.close()}
            >
              <X size={18} />
            </button>
          </div>
          <NavigationRegion
            items={items}
            pathname={pathname}
            onSelect={() => drawer.current?.close()}
          />
        </div>
      </dialog>
      {palette && <Palette items={items} onClose={() => setPalette(false)} />}
      <Suspense>
        <FocusOnNavigation />
      </Suspense>
    </>
  );
}
