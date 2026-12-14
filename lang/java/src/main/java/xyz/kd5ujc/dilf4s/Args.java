package xyz.kd5ujc.dilf4s;

import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;

import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.SchemaReason;

/**
 * A call's arguments checked for null: each in O(1), in the order given, then the parts of a record the binding
 * copied when it was built (a proof's path), each check run only while every one before it has passed. The first that
 * fails is the refused argument, as the schema's {@code ArgumentType}: the parameter's host type and its position in
 * the method's parameter list (from 0, primitives counted, a receiver not). A call with a fixed-cost check of its own
 * (a count, a range, a width) runs it between the two: {@code Args.of(...).then(refusal, check).flatMap(ok ->
 * Args.present().parts(...).then(refusal, call))}. A caller's list or map is never read here: the bridge reads it,
 * once, and checks each element as it is read ({@code CallerRead}), a null one refused by its index. Internal to this
 * package.
 *
 * @param refused the first argument found null, if one was
 */
record Args(Optional<SchemaReason.ArgumentType> refused) {

  private static final Args PRESENT = new Args(Optional.empty());

  /** No argument yet: for the parts a call checks after a fixed-cost check of its own. */
  static Args present() {
    return PRESENT;
  }

  /** The first argument: refused as {@code expected} at {@code position} if {@code value} is null. */
  static Args of(int position, HostType expected, Object value) {
    return PRESENT.and(position, expected, value);
  }

  /** The next argument: refused as {@code expected} at {@code position} if {@code value} is null, unless one before it was. */
  Args and(int position, HostType expected, Object value) {
    return refused.isPresent() || value != null ? this : refuse(expected, position, OptionalLong.empty());
  }

  /**
   * The argument at {@code position} (checked present before) as a whole: refused as {@code expected} if
   * {@code holdsNull} finds a null component, run only if nothing before it failed.
   */
  Args parts(int position, HostType expected, BooleanSupplier holdsNull) {
    return refused.isPresent() || !holdsNull.getAsBoolean() ? this : refuse(expected, position, OptionalLong.empty());
  }

  private static Args refuse(HostType expected, int position, OptionalLong element) {
    return new Args(Optional.of(new SchemaReason.ArgumentType(expected, position, element)));
  }

  /** The refusal of the refused argument, or, if none is refused, what {@code call} gives. */
  <T, E> Result<T, E> then(Function<SchemaReason.ArgumentType, ? extends E> refusal, Supplier<Result<T, E>> call) {
    return refused.<Result<T, E>>map(a -> Result.err(refusal.apply(a))).orElseGet(call);
  }
}
