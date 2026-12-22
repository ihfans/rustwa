import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { POWERED_BY_HREF, PoweredBy } from "./powered-by";

describe("<PoweredBy />", () => {
  it("renders the by:sumberdev badge with the required link attributes", () => {
    render(<PoweredBy />);
    const link = screen.getByRole("link", { name: /by:sumberdev/ });
    expect(link).toHaveAttribute("href", "https://sumberdev.com/?ref=rustwa&utm_source=badge");
    expect(link).toHaveAttribute("href", POWERED_BY_HREF);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener");
    expect(link.getAttribute("rel")).not.toMatch(/nofollow/);
    expect(link).toHaveTextContent("by:sumberdev");
  });

  it.each(["light", "dark", "auto"] as const)("supports the %s variant", (variant) => {
    render(<PoweredBy variant={variant} />);
    expect(screen.getByTestId("powered-by")).toBeInTheDocument();
  });
});
