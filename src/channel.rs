//! The Japanese terrestrial (ISDB-T) UHF channel plan.
//!
//! Physical channels 13 through 52, six megahertz apart, based at the UHF13
//! centre frequency. This is a published allocation, not a device property —
//! every tuner that receives Japanese terrestrial television uses these same
//! numbers.

use std::fmt;

/// Error returned when a physical channel falls outside the Japanese
/// terrestrial UHF allocation (`13..=52`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JapaneseTerrestrialChannelError {
    /// Physical channel number outside `13..=52`.
    UnsupportedPhysicalChannel(i32),
}

impl fmt::Display for JapaneseTerrestrialChannelError {
    #[cold]
    #[optimize(size)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPhysicalChannel(channel) => {
                write!(
                    formatter,
                    "unsupported Japanese terrestrial physical channel {channel}"
                )
            }
        }
    }
}

impl std::error::Error for JapaneseTerrestrialChannelError {}

/// Centre frequency of a Japanese UHF physical channel, in Hz.
///
/// The published allocation: ch13 is 473.142857 MHz and each channel is one
/// 6 MHz step above. Values below channel 13 saturate at the ch13 base
/// frequency and overly large values saturate at [`u32::MAX`]. **Deliberately
/// unvalidated** — which channels are usable is a policy that differs by
/// caller, and stating it here would force one caller's policy on the other.
/// See [`JapaneseTerrestrialChannel`] for the broadcast allocation, and a
/// concrete device crate's frequency conversion (its own `freq_khz`) for the
/// tuner's PLL range.
#[must_use]
#[inline]
pub const fn uhf_centre_frequency_hz(physical_channel: u32) -> u32 {
    473_142_857_u32.saturating_add(
        physical_channel
            .saturating_sub(13)
            .saturating_mul(6_000_000),
    )
}

/// The same value in kHz, rounded — what a tuner PLL takes.
#[must_use]
#[inline]
pub const fn uhf_centre_frequency_khz(physical_channel: u32) -> u32 {
    uhf_centre_frequency_hz(physical_channel).div_ceil(1_000)
}

/// A Japanese terrestrial (UHF) physical channel and its centre frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JapaneseTerrestrialChannel {
    physical_channel: i32,
}

impl JapaneseTerrestrialChannel {
    /// First channel in the current Japanese terrestrial broadcast allocation.
    pub const FIRST_PHYSICAL_CHANNEL: i32 = 13;
    /// Last channel in the current allocation; channels 53–62 were reassigned to mobile.
    pub const LAST_PHYSICAL_CHANNEL: i32 = 52;

    /// Validates a physical channel number against the current `13..=52`
    /// Japanese terrestrial UHF allocation.
    ///
    /// # Errors
    ///
    /// Returns [`JapaneseTerrestrialChannelError::UnsupportedPhysicalChannel`]
    /// when `physical_channel` is outside
    /// [`Self::FIRST_PHYSICAL_CHANNEL`]..=[`Self::LAST_PHYSICAL_CHANNEL`].
    #[inline]
    pub const fn new(physical_channel: i32) -> Result<Self, JapaneseTerrestrialChannelError> {
        if physical_channel < Self::FIRST_PHYSICAL_CHANNEL
            || physical_channel > Self::LAST_PHYSICAL_CHANNEL
        {
            return Err(JapaneseTerrestrialChannelError::UnsupportedPhysicalChannel(
                physical_channel,
            ));
        }
        Ok(Self { physical_channel })
    }

    /// Returns the validated physical channel number (`13..=52`).
    #[must_use]
    #[inline]
    pub const fn physical_channel(&self) -> i32 {
        self.physical_channel
    }

    /// Returns the channel's published centre frequency in Hz.
    #[must_use]
    #[inline]
    pub const fn frequency_hz(&self) -> u32 {
        uhf_centre_frequency_hz(self.physical_channel.cast_unsigned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uhf13_is_the_arib_base_frequency() {
        assert_eq!(
            JapaneseTerrestrialChannel::new(13).unwrap().frequency_hz(),
            473_142_857
        );
    }

    #[test]
    fn each_channel_steps_by_six_megahertz() {
        let ch23 = JapaneseTerrestrialChannel::new(23).unwrap();
        assert_eq!(ch23.frequency_hz(), 473_142_857 + 10 * 6_000_000);
        assert_eq!(ch23.physical_channel(), 23);

        let ch52 = JapaneseTerrestrialChannel::new(52).unwrap();
        assert_eq!(ch52.frequency_hz(), 473_142_857 + 39 * 6_000_000);
    }

    #[test]
    fn channels_outside_the_terrestrial_band_are_rejected() {
        for channel in [12, 53, 0, -1] {
            let error = JapaneseTerrestrialChannel::new(channel)
                .expect_err("channel outside 13..=52 is rejected");
            assert_eq!(
                error,
                JapaneseTerrestrialChannelError::UnsupportedPhysicalChannel(channel)
            );
            assert!(error.to_string().contains(&channel.to_string()));
        }
    }

    #[test]
    fn the_frequency_of_the_last_channel_does_not_overflow() {
        assert_eq!(
            JapaneseTerrestrialChannel::new(52).unwrap().frequency_hz(),
            707_142_857
        );
    }

    #[test]
    fn out_of_range_raw_channels_saturate_without_panicking() {
        assert_eq!(uhf_centre_frequency_hz(0), 473_142_857);
        assert_eq!(uhf_centre_frequency_hz(12), 473_142_857);
        assert_eq!(uhf_centre_frequency_hz(u32::MAX), u32::MAX);
    }
}
