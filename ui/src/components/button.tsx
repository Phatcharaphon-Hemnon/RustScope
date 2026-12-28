import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "../utils"
import * as Slot from "@radix-ui/react-slot"

const buttonVariants = cva(
  "tw:inline-flex tw:box-border tw:max-w-full tw:items-center tw:justify-center tw:gap-2 tw:rounded-lg tw:text-sm tw:font-medium tw:leading-snug tw:whitespace-normal tw:wrap-anywhere tw:transition-all tw:focus-visible:border-ring tw:focus-visible:ring-(length:--space-0-5) tw:focus-visible:ring-ring/50 tw:disabled:pointer-events-none tw:disabled:opacity-50 tw:aria-invalid:border-destructive tw:aria-invalid:ring-destructive/20 tw:dark:aria-invalid:ring-destructive/40 tw:[&_svg]:pointer-events-none tw:[&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "tw:bg-primary tw:text-primary-foreground tw:hover:bg-primary/90",
        destructive:
          "tw:bg-destructive tw:text-white tw:hover:bg-destructive/90 tw:focus-visible:ring-destructive/20 tw:dark:bg-destructive/60 tw:dark:focus-visible:ring-destructive/40",
        outline:
          "tw:border tw:bg-background tw:shadow-xs tw:hover:bg-accent tw:hover:text-accent-foreground tw:dark:border-input tw:dark:bg-input/30 tw:dark:hover:bg-input/50",
        secondary:
          "tw:bg-secondary tw:text-secondary-foreground tw:hover:bg-secondary/80",
        ghost:
          "tw:hover:bg-accent tw:hover:text-accent-foreground tw:dark:hover:bg-accent/50",
        link: "tw:text-primary tw:underline-offset-(--space-1) tw:hover:underline",
      },
      size: {
        default: "tw:min-h-(--control-md) tw:px-4 tw:py-2 tw:has-[>svg]:px-3 tw:[&_svg:not([class*='size-'])]:size-(--icon-md)",
        xs: "tw:min-h-(--control-sm) tw:gap-1 tw:px-2 tw:py-1 tw:text-xs tw:has-[>svg]:px-1.5 tw:[&_svg:not([class*='size-'])]:size-(--icon-sm)",
        sm: "tw:min-h-(--control-sm) tw:gap-1.5 tw:px-3 tw:py-1 tw:has-[>svg]:px-2.5 tw:[&_svg:not([class*='size-'])]:size-(--icon-sm)",
        lg: "tw:min-h-(--control-lg) tw:px-6 tw:py-2 tw:has-[>svg]:px-4 tw:[&_svg:not([class*='size-'])]:size-(--icon-lg)",
        icon: "tw:min-h-(--control-md) tw:min-w-(--control-md) tw:p-0 tw:[&_svg:not([class*='size-'])]:size-(--icon-md)",
        "icon-xs": "tw:min-h-(--control-sm) tw:min-w-(--control-sm) tw:p-0 tw:[&_svg:not([class*='size-'])]:size-(--icon-sm)",
        "icon-sm": "tw:min-h-(--control-sm) tw:min-w-(--control-sm) tw:p-0 tw:[&_svg:not([class*='size-'])]:size-(--icon-sm)",
        "icon-lg": "tw:min-h-(--control-lg) tw:min-w-(--control-lg) tw:p-0 tw:[&_svg:not([class*='size-'])]:size-(--icon-lg)",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
  }) {
  const Comp = asChild ? Slot.Root : "button"

  return (
    <Comp
      data-slot="button"
      data-variant={variant}
      data-size={size}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
