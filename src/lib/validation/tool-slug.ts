import { z } from "zod";

export const toolSlugSchema = z
  .string()
  .max(80)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "Enter a valid tool slug.");
