//! Shared pure-Rust numeric formatting (`ryu`) and checked integer arithmetic
//! used identically by both `vyak-vm` and `vyak-runtime` (`[RT-03|P4]`).

/// Exit code used for deterministic runtime panics (overflow, division by zero, explicit panic).
pub const PANIC_EXIT_CODE: i32 = 101;

/// Formats an `f64` using shortest round-trip decimal formatting (`ryu`),
/// normalizing `-0.0` to `"0.0"`, and printing `"NaN"`, `"inf"`, `"-inf"`.
pub fn format_f64(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v == f64::INFINITY {
        return "inf".to_string();
    }
    if v == f64::NEG_INFINITY {
        return "-inf".to_string();
    }
    if v == 0.0 {
        return "0.0".to_string();
    }
    let mut buf = ryu::Buffer::new();
    buf.format(v).to_string()
}

pub fn checked_add_i64(a: i64, b: i64) -> Result<i64, &'static str> {
    a.checked_add(b).ok_or("integer overflow in i64 add")
}

pub fn checked_sub_i64(a: i64, b: i64) -> Result<i64, &'static str> {
    a.checked_sub(b).ok_or("integer overflow in i64 sub")
}

pub fn checked_mul_i64(a: i64, b: i64) -> Result<i64, &'static str> {
    a.checked_mul(b).ok_or("integer overflow in i64 mul")
}

pub fn checked_div_i64(a: i64, b: i64) -> Result<i64, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    a.checked_div(b).ok_or("integer overflow in i64 div")
}

pub fn checked_rem_i64(a: i64, b: i64) -> Result<i64, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    a.checked_rem(b).ok_or("integer overflow in i64 rem")
}

pub fn checked_neg_i64(a: i64) -> Result<i64, &'static str> {
    a.checked_neg().ok_or("integer overflow in i64 neg")
}

pub fn checked_add_i32(a: i32, b: i32) -> Result<i32, &'static str> {
    a.checked_add(b).ok_or("integer overflow in i32 add")
}

pub fn checked_sub_i32(a: i32, b: i32) -> Result<i32, &'static str> {
    a.checked_sub(b).ok_or("integer overflow in i32 sub")
}

pub fn checked_mul_i32(a: i32, b: i32) -> Result<i32, &'static str> {
    a.checked_mul(b).ok_or("integer overflow in i32 mul")
}

pub fn checked_div_i32(a: i32, b: i32) -> Result<i32, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    a.checked_div(b).ok_or("integer overflow in i32 div")
}

pub fn checked_rem_i32(a: i32, b: i32) -> Result<i32, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    a.checked_rem(b).ok_or("integer overflow in i32 rem")
}

pub fn checked_neg_i32(a: i32) -> Result<i32, &'static str> {
    a.checked_neg().ok_or("integer overflow in i32 neg")
}

pub fn checked_add_u64(a: u64, b: u64) -> Result<u64, &'static str> {
    a.checked_add(b).ok_or("integer overflow in u64 add")
}

pub fn checked_sub_u64(a: u64, b: u64) -> Result<u64, &'static str> {
    a.checked_sub(b).ok_or("integer overflow in u64 sub")
}

pub fn checked_mul_u64(a: u64, b: u64) -> Result<u64, &'static str> {
    a.checked_mul(b).ok_or("integer overflow in u64 mul")
}

pub fn checked_div_u64(a: u64, b: u64) -> Result<u64, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    Ok(a / b)
}

pub fn checked_rem_u64(a: u64, b: u64) -> Result<u64, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    Ok(a % b)
}

pub fn checked_add_u32(a: u32, b: u32) -> Result<u32, &'static str> {
    a.checked_add(b).ok_or("integer overflow in u32 add")
}

pub fn checked_sub_u32(a: u32, b: u32) -> Result<u32, &'static str> {
    a.checked_sub(b).ok_or("integer overflow in u32 sub")
}

pub fn checked_mul_u32(a: u32, b: u32) -> Result<u32, &'static str> {
    a.checked_mul(b).ok_or("integer overflow in u32 mul")
}

pub fn checked_div_u32(a: u32, b: u32) -> Result<u32, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    Ok(a / b)
}

pub fn checked_rem_u32(a: u32, b: u32) -> Result<u32, &'static str> {
    if b == 0 {
        return Err("division by zero");
    }
    Ok(a % b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_formatting_edge_cases() {
        assert_eq!(format_f64(-0.0), "0.0");
        assert_eq!(format_f64(0.0), "0.0");
        assert_eq!(format_f64(f64::NAN), "NaN");
        assert_eq!(format_f64(f64::INFINITY), "inf");
        assert_eq!(format_f64(f64::NEG_INFINITY), "-inf");
        assert_eq!(format_f64(42.5), "42.5");
        assert_eq!(format_f64(1.0), "1.0");
    }

    #[test]
    fn checked_math_overflow_and_div_zero() {
        assert_eq!(checked_add_i64(2, 3), Ok(5));
        assert!(checked_add_i64(i64::MAX, 1).is_err());
        assert!(checked_sub_i64(i64::MIN, 1).is_err());
        assert!(checked_mul_i64(i64::MAX, 2).is_err());
        assert!(checked_div_i64(10, 0).is_err());
        assert!(checked_div_i64(i64::MIN, -1).is_err());
        assert!(checked_rem_i64(10, 0).is_err());
        assert!(checked_neg_i64(i64::MIN).is_err());

        assert!(checked_add_i32(i32::MAX, 1).is_err());
        assert!(checked_sub_u64(0, 1).is_err());
        assert!(checked_div_u32(5, 0).is_err());
    }
}
