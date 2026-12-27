//! This module contains the WARN codes, aimed at providing a one-to-one mapping of NWS CAP codes.
//!
//! NOTE:
//! All values in this module are not official and are subject to change.
//! The table is not production-ready and if shipped has a significant risk of interpreting a code
//! incorrectly, causing a false alarm or missing a warning. Use at your own risk.

// ADR 	ADR 	Administrative Message
// AdminMsg
// AVA 	AVA 	Avalanche Watch
// AvalancheWatch
// AVW 	AVW 	Avalanche Warning
// AvalancheWarning
// BLU 	BLU 	Blue Alert
// BlueAlert
// BZW 	BZW 	Blizzard Warning
// Blizzard
// CAE 	CAE 	Child Abduction Emergency
// ChildAbduction
// CDW 	CDW 	Civil Danger Warning
// CivilDanger
// CEM 	CEM 	Civil Emergency Message
// CivilEmergency
// CFA 	CFA 	Coastal Flood Watch
// CoastalFloodWatch
// CFA 	LSA 	Lakeshore Flood Watch
// LakeshoreFloodWatch
// CFW 	CFW 	Coastal Flood Warning
// CoastalFloodWarning
// CFW 	LSW 	Lakeshore Flood Warning
// LakeshoreFloodWarning
// DSW 	DSW 	Dust Storm Warning
// DustStorm
// EQW 	EQW 	Earthquake Warning
// Earthquake
// EVI 	EVI 	Evacuation - Immediate
// ImmediateEvacuation
// EWW 	EWW 	Extreme Wind Warning
// ExtremeWind
// FFA 	FFA 	Flash Flood Watch
// FlashFloodWatch
// FFA 	FAA 	Flood Watch
// FloodWatch
// FFS 	FFW 	Flash Flood Warning
// FlashFloodWarning
// FFW 	FFW 	Flash Flood Warning
// FLA 	FLA 	Flood Watch
// FLS 	FAW 	Flood Warning
// FloodWarning
// FLS 	FLW 	Flood Warning
// FLW 	FAW 	Flood Warning
// FLW 	FLW 	Flood Warning
// FRW 	FRW 	Fire Warning
// Fire
// HLS 	HLS 	Tropical Cyclone Statement
// TropicalCyclone
// HLS 	TYS 	Typhoon Local Statement
// TyphoonLocal
// HMW 	HMW 	Hazardous Materials Warning
// HazardousMaterials
// HUA 	HUA 	Hurricane Watch
// HurricaneWatch
// HUA 	TYA 	Typhoon Watch
// TyphoonWatch
// HUW 	HUW 	Hurricane Warning
// HurricaneWarning
// HUW 	TYW 	Typhoon Warning
// TyphoonWarning
// HWA 	HWA 	High Wind Watch
// HighWindWatch
// HWW 	HWW 	High Wind Warning
// HighWindWarning
// LAE 	LAE 	Local Area Emergency
// LocalAreaEmergency
// LEW 	LEW 	Law Enforcement Warning
// LawEnforcement
// NUW 	NUW 	Nuclear Power Plant Warning
// NuclearPowerPlant
// NWS 	AQA 	Air Quality Alert
// AirQuality
// NWS 	ASY 	Air Stagnation Advisory
// AirStagnation
// NWS 	AFY 	Ashfall Advisory
// AshfallAdvisory
// NWS 	MHY 	Ashfall Advisory
// NWS 	MHW 	Ashfall Warning
// AshfallWarning
// NWS 	SAB 	Avalanche Advisory
// AvalancheAdvisory
// NWS 	BHS 	Beach Hazards Statement
// BeachHazards
// NWS 	DUY 	Blowing Dust Advisory
// BlowingDustAdvisory
// NWS 	DUW 	Blowing Dust Warning
// BlowingDustWarning
// NWS 	BWY 	Brisk Wind Advisory
// BriskWind
// NWS 	CFY 	Coastal Flood Advisory
// CoastalFloodAdvisory
// NWS 	CFS 	Coastal Flood Statement
// CoastalFloodStatement
// NWS 	CWY 	Cold Weather Advisory
// ColdWeather
// NWS 	FGY 	Dense Fog Advisory
// DenseFog
// NWS 	MFY 	Dense Fog Advisory
// NWS 	MSY 	Dense Smoke Advisory
// NWS 	SMY 	Dense Smoke Advisory
// DenseSmoke
// NWS 	DSY 	Dust Advisory
// Dust
// NWS 	ECA 	Extreme Cold Watch
// ExtremeColdWatch
// NWS 	ECW 	Extreme Cold Warning
// ExtremeColdWarning
// NWS 	RFD 	Extreme Fire Danger
// ExtremeFire
// NWS 	XHA 	Extreme Heat Watch
// ExtremeHeatWatch
// NWS 	XHW 	Extreme Heat Warning
// ExtremeHeatWarning
// NWS 	FWA 	Fire Weather Watch
// FireWeatherWatch
// NWS 	FAY 	Flood Advisory
// FloodAdvisory
// NWS 	FLY 	Flood Advisory
// NWS 	FZW 	Freeze Warning
// FreezeWarning
// NWS 	FZA 	Freeze Watch
// FreezeWatch
// NWS 	ZFY 	Freezing Fog Advisory
// FreezingFog
// NWS 	FRY 	Frost Advisory
// Frost
// NWS 	GLW 	Gale Warning
// GaleWarning
// NWS 	GLA 	Gale Watch
// GaleWatch
// NWS 	HZW 	Hard Freeze Warning
// HardFreezeWarning
// NWS 	HZA 	Hard Freeze Watch
// HardFreezeWatch
// NWS 	SEW 	Hazardous Seas Warning
// HazardousSeasWarning
// NWS 	SEA 	Hazardous Seas Watch
// HazardousSeasWatch
// NWS 	HTY 	Heat Advisory
// Heat
// NWS 	UPY 	Freezing Spray Advisory
// FreezingSpray
// NWS 	UPW 	Heavy Freezing Spray Warning
// HeavyFreezingSprayWarning
// NWS 	UPA 	Heavy Freezing Spray Watch
// HeavyFreezingSprayWatch
// NWS 	SUY 	High Surf Advisory
// HighSurfAdvisory
// NWS 	SUW 	High Surf Warning
// HighSurfWarning
// NWS 	HFW 	Hurricane Force Wind Warning
// HurricaneForceWindWarning
// NWS 	HFA 	Hurricane Force Wind Watch
// HurricaneForceWindWatch
// NWS 	ESF 	Hydrologic Outlook
// HydrologicOutlook
// NWS 	LWY 	Lake Wind Advisory
// LakeWind
// NWS 	LSY 	Lakeshore Flood Advisory
// LakeshoreFloodAdvisory
// NWS 	LSS 	Lakeshore Flood Statement
// LakeshoreFloodStatement
// NWS 	LOY 	Low Water Advisory
// LowWater
// NWS 	MWS 	Marine Weather Statement
// MarineWeather
// NWS 	FWW 	Red Flag Warning
// RedFlag
// NWS 	RPS 	Rip Current Statement
// RipCurrent
// NWS 	SCY 	Small Craft Advisory
// SmallCraftAdvisory
// NWS 	SWY 	Small Craft Advisory for Hazardous Seas
// SmallCraftAdvisoryForHazardousSeas
// NWS 	RBY 	Small Craft Advisory for Rough Bar
// SmallCraftAdvisoryForRoughBar
// NWS 	SIY 	Small Craft Advisory for Winds
// SmallCraftAdvisoryForWinds
// NWS 	MAW 	Special Marine Warning
// SpecialMarineWarning
// NWS 	SRW 	Storm Warning
// StormWarning
// NWS 	SRA 	Storm Watch
// StormWatch
// NWS 	HUS 	Tropical Cyclone Statement
//
// NWS 	TSY 	Tsunami Advisory
// TsunamiAdvisory
// NWS 	WIY 	Wind Advisory
// Wind
// NWS 	WWY 	Winter Weather Advisory
// WinterWeather
// RHW 	RHW 	Radiological Hazard Warning
// RadiologicalHazard
// SMW 	MAW 	Special Marine Warning
// SPS 	SPS 	Special Weather Statement
// SpecialWeatherStatement
// SPW 	SPW 	Shelter In Place Warning
// ShelterInPlace
// SSA 	SSA 	Storm Surge Watch
// StormSurgeWatch
// SSW 	SSW 	Storm Surge Warning
// StormSurgeWarning
// SVA 	SVA 	Severe Thunderstorm Watch
// SevereThunderstormWatch
// SVR 	SVW 	Severe Thunderstorm Warning
// SevereThunderstormWarning
// SVS 	EWW 	Extreme Wind Warning
// ExtremeWindWarning
// SVS 	SVW 	Severe Thunderstorm Warning
// SevereThunderstorm
// SVS 	SQW 	Snow Squall Warning
// SnowSquall
// SVS 	TOW 	Tornado Warning
// TornadoWarning
// TOA 	TOA 	Tornado Watch
// TornadoWatch
// TOE 	TOE 	911 Telephone Outage
// NineOneOneTelephoneOutage
// TOR 	TOW 	Tornado Warning
// TRA 	TRA 	Tropical Storm Watch
// TropicalStormWatch
// TRW 	TRW 	Tropical Storm Warning
// TropicalStormWarning
// TSA 	TSA 	Tsunami Watch
// TsunamiWatch
// TSW 	TSW 	Tsunami Warning
// TsunamiWarning
// VOW 	VOW 	Volcano Warning
// Volcano
// WSA 	ECA 	Extreme Cold Watch
// ExtremeColdWatch
// WSA 	WSA 	Winter Storm Watch
// WinterStormWatch
// WSW 	ECW 	Extreme Cold Warning (Alaska only)
// ExtremeCold
// WSW 	ISW 	Ice Storm Warning
// IceStorm
// WSW 	LEW 	Lake Effect Snow Warning
// LakeEffectSnow
// WSW 	WSW 	Winter Storm Warning
// WinterStormWarning

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NwsCapCode {
    Adr,
    Afy,
    Aqa,
    Asy,
    Ava,
    Avw,
    Bhs,
    Blu,
    Bwy,
    Bzw,
    Cae,
    Cdw,
    Cem,
    Cfa,
    Cfs,
    Cfw,
    Cfy,
    Cwy,
    Dsw,
    Dsy,
    Duw,
    Duy,
    Eca,
    Ecw,
    Eqw,
    Esf,
    Evi,
    Eww,
    Faa,
    Faw,
    Fay,
    Ffa,
    Ffw,
    Fgy,
    Fla,
    Flw,
    Fly,
    Frw,
    Fry,
    Fwa,
    Fww,
    Fza,
    Fzw,
    Gla,
    Glw,
    Hfa,
    Hfw,
    Hls,
    Hmw,
    Hty,
    Hua,
    Hus,
    Huw,
    Hwa,
    Hww,
    Hza,
    Hzw,
    Isw,
    Lae,
    Lew,
    Loy,
    Lsa,
    Lss,
    Lsw,
    Lsy,
    Lwy,
    Maw,
    Mfy,
    Mhw,
    Mhy,
    Msy,
    Mws,
    Nuw,
    Rby,
    Rfd,
    Rhw,
    Rps,
    Sab,
    Scy,
    Sea,
    Sew,
    Siy,
    Smy,
    Sps,
    Spw,
    Sqw,
    Sra,
    Srw,
    Ssa,
    Ssw,
    Suw,
    Suy,
    Sva,
    Svw,
    Swy,
    Toa,
    Toe,
    Tow,
    Tra,
    Trw,
    Tsa,
    Tsw,
    Tsy,
    Tya,
    Tys,
    Tyw,
    Upa,
    Upw,
    Upy,
    Vow,
    Wiy,
    Wsa,
    Wsw,
    Wwy,
    Xha,
    Xhw,
    Zfy,
}

pub static CODE_DESCRIPTIONS: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "ADR" => "Administrative Message",
    "AFY" => "Ashfall Advisory",
    "AQA" => "Air Quality Alert",
    "ASY" => "Air Stagnation Advisory",
    "AVA" => "Avalanche Watch",
    "AVW" => "Avalanche Warning",
    "BHS" => "Beach Hazards Statement",
    "BLU" => "Blue Alert",
    "BWY" => "Brisk Wind Advisory",
    "BZW" => "Blizzard Warning",
    "CAE" => "Child Abduction Emergency",
    "CDW" => "Civil Danger Warning",
    "CEM" => "Civil Emergency Message",
    "CFA" => "Coastal Flood Watch",
    "CFS" => "Coastal Flood Statement",
    "CFW" => "Coastal Flood Warning",
    "CFY" => "Coastal Flood Advisory",
    "CWY" => "Cold Weather Advisory",
    "DSW" => "Dust Storm Warning",
    "DSY" => "Dust Advisory",
    "DUW" => "Blowing Dust Warning",
    "DUY" => "Blowing Dust Advisory",
    "ECA" => "Extreme Cold Watch",
    "ECW" => "Extreme Cold Warning",
    "EQW" => "Earthquake Warning",
    "ESF" => "Hydrologic Outlook",
    "EVI" => "Evacuation - Immediate",
    "EWW" => "Extreme Wind Warning",
    "FAA" => "Flood Watch",
    "FAW" => "Flood Warning",
    "FAY" => "Flood Advisory",
    "FFA" => "Flash Flood Watch",
    "FFW" => "Flash Flood Warning",
    "FGY" => "Dense Fog Advisory",
    "FLA" => "Flood Watch",
    "FLW" => "Flood Warning",
    "FLY" => "Flood Advisory",
    "FRW" => "Fire Warning",
    "FRY" => "Frost Advisory",
    "FWA" => "Fire Weather Watch",
    "FWW" => "Red Flag Warning",
    "FZA" => "Freeze Watch",
    "FZW" => "Freeze Warning",
    "GLA" => "Gale Watch",
    "GLW" => "Gale Warning",
    "HFA" => "Hurricane Force Wind Watch",
    "HFW" => "Hurricane Force Wind Warning",
    "HLS" => "Tropical Cyclone Statement",
    "HMW" => "Hazardous Materials Warning",
    "HTY" => "Heat Advisory",
    "HUA" => "Hurricane Watch",
    "HUS" => "Tropical Cyclone Statement",
    "HUW" => "Hurricane Warning",
    "HWA" => "High Wind Watch",
    "HWW" => "High Wind Warning",
    "HZA" => "Hard Freeze Watch",
    "HZW" => "Hard Freeze Warning",
    "ISW" => "Ice Storm Warning",
    "LAE" => "Local Area Emergency",
    "LEW" => "Law Enforcement Warning",
    "LOY" => "Low Water Advisory",
    "LSA" => "Lakeshore Flood Watch",
    "LSS" => "Lakeshore Flood Statement",
    "LSW" => "Lakeshore Flood Warning",
    "LSY" => "Lakeshore Flood Advisory",
    "LWY" => "Lake Wind Advisory",
    "MAW" => "Special Marine Warning",
    "MFY" => "Dense Fog Advisory",
    "MHW" => "Ashfall Warning",
    "MHY" => "Ashfall Advisory",
    "MSY" => "Dense Smoke Advisory",
    "MWS" => "Marine Weather Statement",
    "NUW" => "Nuclear Power Plant Warning",
    "RBY" => "Small Craft Advisory for Rough Bar",
    "RFD" => "Extreme Fire Danger",
    "RHW" => "Radiological Hazard Warning",
    "RPS" => "Rip Current Statement",
    "SAB" => "Avalanche Advisory",
    "SCY" => "Small Craft Advisory",
    "SEA" => "Hazardous Seas Watch",
    "SEW" => "Hazardous Seas Warning",
    "SIY" => "Small Craft Advisory for Winds",
    "SMY" => "Dense Smoke Advisory",
    "SPS" => "Special Weather Statement",
    "SPW" => "Shelter In Place Warning",
    "SQW" => "Snow Squall Warning",
    "SRA" => "Storm Watch",
    "SRW" => "Storm Warning",
    "SSA" => "Storm Surge Watch",
    "SSW" => "Storm Surge Warning",
    "SUW" => "High Surf Warning",
    "SUY" => "High Surf Advisory",
    "SVA" => "Severe Thunderstorm Watch",
    "SVW" => "Severe Thunderstorm Warning",
    "SWY" => "Small Craft Advisory for Hazardous Seas",
    "TOA" => "Tornado Watch",
    "TOE" => "911 Telephone Outage",
    "TOW" => "Tornado Warning",
    "TRA" => "Tropical Storm Watch",
    "TRW" => "Tropical Storm Warning",
    "TSA" => "Tsunami Watch",
    "TSW" => "Tsunami Warning",
    "TSY" => "Tsunami Advisory",
    "TYA" => "Typhoon Watch",
    "TYS" => "Typhoon Local Statement",
    "TYW" => "Typhoon Warning",
    "UPA" => "Heavy Freezing Spray Watch",
    "UPW" => "Heavy Freezing Spray Warning",
    "UPY" => "Freezing Spray Advisory",
    "VOW" => "Volcano Warning",
    "WIY" => "Wind Advisory",
    "WSA" => "Winter Storm Watch",
    "WSW" => "Winter Storm Warning",
    "WWY" => "Winter Weather Advisory",
    "XHA" => "Extreme Heat Watch",
    "XHW" => "Extreme Heat Warning",
    "ZFY" => "Freezing Fog Advisory",
};

impl NwsCapCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            NwsCapCode::Adr => "ADR",
            NwsCapCode::Afy => "AFY",
            NwsCapCode::Aqa => "AQA",
            NwsCapCode::Asy => "ASY",
            NwsCapCode::Ava => "AVA",
            NwsCapCode::Avw => "AVW",
            NwsCapCode::Bhs => "BHS",
            NwsCapCode::Blu => "BLU",
            NwsCapCode::Bwy => "BWY",
            NwsCapCode::Bzw => "BZW",
            NwsCapCode::Cae => "CAE",
            NwsCapCode::Cdw => "CDW",
            NwsCapCode::Cem => "CEM",
            NwsCapCode::Cfa => "CFA",
            NwsCapCode::Cfs => "CFS",
            NwsCapCode::Cfw => "CFW",
            NwsCapCode::Cfy => "CFY",
            NwsCapCode::Cwy => "CWY",
            NwsCapCode::Dsw => "DSW",
            NwsCapCode::Dsy => "DSY",
            NwsCapCode::Duw => "DUW",
            NwsCapCode::Duy => "DUY",
            NwsCapCode::Eca => "ECA",
            NwsCapCode::Ecw => "ECW",
            NwsCapCode::Eqw => "EQW",
            NwsCapCode::Esf => "ESF",
            NwsCapCode::Evi => "EVI",
            NwsCapCode::Eww => "EWW",
            NwsCapCode::Faa => "FAA",
            NwsCapCode::Faw => "FAW",
            NwsCapCode::Fay => "FAY",
            NwsCapCode::Ffa => "FFA",
            NwsCapCode::Ffw => "FFW",
            NwsCapCode::Fgy => "FGY",
            NwsCapCode::Fla => "FLA",
            NwsCapCode::Flw => "FLW",
            NwsCapCode::Fly => "FLY",
            NwsCapCode::Frw => "FRW",
            NwsCapCode::Fry => "FRY",
            NwsCapCode::Fwa => "FWA",
            NwsCapCode::Fww => "FWW",
            NwsCapCode::Fza => "FZA",
            NwsCapCode::Fzw => "FZW",
            NwsCapCode::Gla => "GLA",
            NwsCapCode::Glw => "GLW",
            NwsCapCode::Hfa => "HFA",
            NwsCapCode::Hfw => "HFW",
            NwsCapCode::Hls => "HLS",
            NwsCapCode::Hmw => "HMW",
            NwsCapCode::Hty => "HTY",
            NwsCapCode::Hua => "HUA",
            NwsCapCode::Hus => "HUS",
            NwsCapCode::Huw => "HUW",
            NwsCapCode::Hwa => "HWA",
            NwsCapCode::Hww => "HWW",
            NwsCapCode::Hza => "HZA",
            NwsCapCode::Hzw => "HZW",
            NwsCapCode::Isw => "ISW",
            NwsCapCode::Lae => "LAE",
            NwsCapCode::Lew => "LEW",
            NwsCapCode::Loy => "LOY",
            NwsCapCode::Lsa => "LSA",
            NwsCapCode::Lss => "LSS",
            NwsCapCode::Lsw => "LSW",
            NwsCapCode::Lsy => "LSY",
            NwsCapCode::Lwy => "LWY",
            NwsCapCode::Maw => "MAW",
            NwsCapCode::Mfy => "MFY",
            NwsCapCode::Mhw => "MHW",
            NwsCapCode::Mhy => "MHY",
            NwsCapCode::Msy => "MSY",
            NwsCapCode::Mws => "MWS",
            NwsCapCode::Nuw => "NUW",
            NwsCapCode::Rby => "RBY",
            NwsCapCode::Rfd => "RFD",
            NwsCapCode::Rhw => "RHW",
            NwsCapCode::Rps => "RPS",
            NwsCapCode::Sab => "SAB",
            NwsCapCode::Scy => "SCY",
            NwsCapCode::Sea => "SEA",
            NwsCapCode::Sew => "SEW",
            NwsCapCode::Siy => "SIY",
            NwsCapCode::Smy => "SMY",
            NwsCapCode::Sps => "SPS",
            NwsCapCode::Spw => "SPW",
            NwsCapCode::Sqw => "SQW",
            NwsCapCode::Sra => "SRA",
            NwsCapCode::Srw => "SRW",
            NwsCapCode::Ssa => "SSA",
            NwsCapCode::Ssw => "SSW",
            NwsCapCode::Suw => "SUW",
            NwsCapCode::Suy => "SUY",
            NwsCapCode::Sva => "SVA",
            NwsCapCode::Svw => "SVW",
            NwsCapCode::Swy => "SWY",
            NwsCapCode::Toa => "TOA",
            NwsCapCode::Toe => "TOE",
            NwsCapCode::Tow => "TOW",
            NwsCapCode::Tra => "TRA",
            NwsCapCode::Trw => "TRW",
            NwsCapCode::Tsa => "TSA",
            NwsCapCode::Tsw => "TSW",
            NwsCapCode::Tsy => "TSY",
            NwsCapCode::Tya => "TYA",
            NwsCapCode::Tys => "TYS",
            NwsCapCode::Tyw => "TYW",
            NwsCapCode::Upa => "UPA",
            NwsCapCode::Upw => "UPW",
            NwsCapCode::Upy => "UPY",
            NwsCapCode::Vow => "VOW",
            NwsCapCode::Wiy => "WIY",
            NwsCapCode::Wsa => "WSA",
            NwsCapCode::Wsw => "WSW",
            NwsCapCode::Wwy => "WWY",
            NwsCapCode::Xha => "XHA",
            NwsCapCode::Xhw => "XHW",
            NwsCapCode::Zfy => "ZFY",
        }
    }

    pub fn description(&self) -> &'static str {
        CODE_DESCRIPTIONS[self.as_str()]
    }
}

// | hazard_major | hazard_minor | Meaning                |
// | ------------ | ------------ | ---------------------- |
// | 0            | 0            | RESERVED (invalid)     |
// | 1            | 0            | Geophysical Unknown    |
// | 1            | 1            | Earthquake             |
// | 1            | 2            | Landslide              |
// | 1            | 3            | Tsunami                |
// | 2            | 0            | Meteorological Unknown |
// | 2            | 1            | Storm                  |
// | 2            | 2            | Flood                  |
// | 3            | 0            | Safety Unknown         |
// | 4            | 0            | Security Unknown       |
// | 4            | 1            | Terrorism              |
// | 4            | 2            | Military Activity      |
// | 5            | 0            | Rescue Unknown         |
// | 6            | 0            | Fire Unknown           |
// | 6            | 1            | Wildfire               |
// | 6            | 2            | City Fire              |
// | 6            | 3            | Prescribed Fire        |
// | 7            | 0            | Health Unknown         |
// | 8            | 0            | Environmental Unknown  |
// | 8            | 1            | Air pollution          |
// | 9            | 0            | Transport Unknown      |
// | 0x0A         | 0            | Infra Unknown          |
// | 0x0B         | 0            | CBRNE Unknown          |
// | 0xFF         | 0            | Other                  |

pub enum WarnMajorCategory {
    Reserved = 0x0,
    Geophysical = 0x1,
    Meteorolgical = 0x2,
    Safety = 0x3,
    Security = 0x4,
    Rescue = 0x5,
    Fire = 0x6,
    Health = 0x7,
    Environmental = 0x8,
    Transport = 0x9,
    Infra = 0xA,
    CBRNE = 0xB,
    Other = 0xFF,
}

// ADR 	ADR 	Administrative Message
// AdminMsg
// AVA 	AVA 	Avalanche Watch
// AvalancheWatch
// AVW 	AVW 	Avalanche Warning
// AvalancheWarning
// BLU 	BLU 	Blue Alert
// BlueAlert
// BZW 	BZW 	Blizzard Warning
// Blizzard
// CAE 	CAE 	Child Abduction Emergency
// ChildAbduction
// CDW 	CDW 	Civil Danger Warning
// CivilDanger
// CEM 	CEM 	Civil Emergency Message
// CivilEmergency
// CFA 	CFA 	Coastal Flood Watch
// CoastalFloodWatch
// CFA 	LSA 	Lakeshore Flood Watch
// LakeshoreFloodWatch
// CFW 	CFW 	Coastal Flood Warning
// CoastalFlood
// CFW 	LSW 	Lakeshore Flood Warning
// LakeshoreFlood
// DSW 	DSW 	Dust Storm Warning
// DustStorm
// EQW 	EQW 	Earthquake Warning
// Earthquake
// EVI 	EVI 	Evacuation - Immediate
// ImmediateEvacuation
// EWW 	EWW 	Extreme Wind Warning
// ExtremeWind
// FFA 	FFA 	Flash Flood Watch
// FlashFloodWatch
// FFA 	FAA 	Flood Watch
// FloodWatch
// FFS 	FFW 	Flash Flood Warning
// FlashFlood
// FFW 	FFW 	Flash Flood Warning
// FLA 	FLA 	Flood Watch
// FLS 	FAW 	Flood Warning
// Flood
// FLS 	FLW 	Flood Warning
// FLW 	FAW 	Flood Warning
// FLW 	FLW 	Flood Warning
// FRW 	FRW 	Fire Warning
// Fire
// HLS 	HLS 	Tropical Cyclone Statement
// TropicalCyclone
// HLS 	TYS 	Typhoon Local Statement
// TyphoonLocal
// HMW 	HMW 	Hazardous Materials Warning
// HazardousMaterials
// HUA 	HUA 	Hurricane Watch
// HurricaneWatch
// HUA 	TYA 	Typhoon Watch
// TyphoonWatch
// HUW 	HUW 	Hurricane Warning
// Hurricane
// HUW 	TYW 	Typhoon Warning
// Typhoon
// HWA 	HWA 	High Wind Watch
// HighWindWatch
// HWW 	HWW 	High Wind Warning
// HighWind
// LAE 	LAE 	Local Area Emergency
// LocalAreaEmergency
// LEW 	LEW 	Law Enforcement Warning
// LawEnforcement
// NUW 	NUW 	Nuclear Power Plant Warning
// NuclearPowerPlant
// NWS 	AQA 	Air Quality Alert
// AirQuality
// NWS 	ASY 	Air Stagnation Advisory
// AirStagnation
// NWS 	AFY 	Ashfall Advisory
// NWS 	MHY 	Ashfall Advisory
// NWS 	MHW 	Ashfall Warning
// NWS 	SAB 	Avalanche Advisory
// AvalancheAdvisory
// NWS 	BHS 	Beach Hazards Statement
// BeachHazards
// NWS 	DUY 	Blowing Dust Advisory
// BlowingDustAdvisory
// NWS 	DUW 	Blowing Dust Warning
// BlowingDust
// NWS 	BWY 	Brisk Wind Advisory
// BriskWind
// NWS 	CFY 	Coastal Flood Advisory
// CoastalFloodAdvisory
// NWS 	CFS 	Coastal Flood Statement
// CoastalFloodStatement
// NWS 	CWY 	Cold Weather Advisory
// ColdWeather
// NWS 	FGY 	Dense Fog Advisory
// DenseFog
// NWS 	MFY 	Dense Fog Advisory
// NWS 	MSY 	Dense Smoke Advisory
// NWS 	SMY 	Dense Smoke Advisory
// DenseSmoke
// NWS 	DSY 	Dust Advisory
// Dust
// NWS 	ECA 	Extreme Cold Watch
// ExtremeColdWatch
// NWS 	ECW 	Extreme Cold Warning
// ExtremeCold
// NWS 	RFD 	Extreme Fire Danger
// ExtremeFire
// NWS 	XHA 	Extreme Heat Watch
// ExtremeHeatWatch
// NWS 	XHW 	Extreme Heat Warning
// ExtremeHeat
// NWS 	FWA 	Fire Weather Watch
// FireWeatherWatch
// NWS 	FAY 	Flood Advisory
// FloodAdvisory
// NWS 	FLY 	Flood Advisory
// NWS 	FZW 	Freeze Warning
// Freeze
// NWS 	FZA 	Freeze Watch
// FreezeWatch
// NWS 	ZFY 	Freezing Fog Advisory
// FreezingFog
// NWS 	FRY 	Frost Advisory
// Frost
// NWS 	GLW 	Gale Warning
// Gale
// NWS 	GLA 	Gale Watch
// GaleWatch
// NWS 	HZW 	Hard Freeze Warning
// HardFreeze
// NWS 	HZA 	Hard Freeze Watch
// HardFreezeWatch
// NWS 	SEW 	Hazardous Seas Warning
// HazardousSeas
// NWS 	SEA 	Hazardous Seas Watch
// HazardousSeasWatch
// NWS 	HTY 	Heat Advisory
// Heat
// NWS 	UPY 	Freezing Spray Advisory
// FreezingSpray
// NWS 	UPW 	Heavy Freezing Spray Warning
// HeavyFreezingSpray
// NWS 	UPA 	Heavy Freezing Spray Watch
// HeavyFreezingSprayWatch
// NWS 	SUY 	High Surf Advisory
// HighSurfAdvisory
// NWS 	SUW 	High Surf Warning
// HighSurf
// NWS 	HFW 	Hurricane Force Wind Warning
// HurricaneForceWind
// NWS 	HFA 	Hurricane Force Wind Watch
// HurricaneForceWindWatch
// NWS 	ESF 	Hydrologic Outlook
// HydrologicOutlook
// NWS 	LWY 	Lake Wind Advisory
// LakeWind
// NWS 	LSY 	Lakeshore Flood Advisory
// LakeshoreFloodAdvisory
// NWS 	LSS 	Lakeshore Flood Statement
// LakeshoreFloodStatement
// NWS 	LOY 	Low Water Advisory
// LowWater
// NWS 	MWS 	Marine Weather Statement
// MarineWeather
// NWS 	FWW 	Red Flag Warning
// RedFlag
// NWS 	RPS 	Rip Current Statement
// RipCurrent
// NWS 	SCY 	Small Craft Advisory
// SmallCraftAdvisory
// NWS 	SWY 	Small Craft Advisory for Hazardous Seas
// SmallCraftAdvisoryForHazardousSeas
// NWS 	RBY 	Small Craft Advisory for Rough Bar
// SmallCraftAdvisoryForRoughBar
// NWS 	SIY 	Small Craft Advisory for Winds
// SmallCraftAdvisoryForWinds
// NWS 	MAW 	Special Marine Warning
// SpecialMarine
// NWS 	SRW 	Storm Warning
// Storm
// NWS 	SRA 	Storm Watch
// StormWatch
// NWS 	HUS 	Tropical Cyclone Statement
//
// NWS 	TSY 	Tsunami Advisory
// TsunamiAdvisory
// NWS 	WIY 	Wind Advisory
// Wind
// NWS 	WWY 	Winter Weather Advisory
// WinterWeather
// RHW 	RHW 	Radiological Hazard Warning
// RadiologicalHazard
// SMW 	MAW 	Special Marine Warning
// SPS 	SPS 	Special Weather Statement
// SpecialWeatherStatement
// SPW 	SPW 	Shelter In Place Warning
// ShelterInPlace
// SSA 	SSA 	Storm Surge Watch
// StormSurgeWatch
// SSW 	SSW 	Storm Surge Warning
// StormSurge
// SVA 	SVA 	Severe Thunderstorm Watch
// SevereThunderstormWatch
// SVR 	SVW 	Severe Thunderstorm Warning
// SevereThunderstorm
// SVS 	EWW 	Extreme Wind Warning
// ExtremeWind
// SVS 	SVW 	Severe Thunderstorm Warning
// SevereThunderstorm
// SVS 	SQW 	Snow Squall Warning
// SnowSquall
// SVS 	TOW 	Tornado Warning
// Tornado
// TOA 	TOA 	Tornado Watch
// TornadoWatch
// TOE 	TOE 	911 Telephone Outage
// NineOneOneTelephoneOutage
// TOR 	TOW 	Tornado Warning
// TRA 	TRA 	Tropical Storm Watch
// TropicalStormWatch
// TRW 	TRW 	Tropical Storm Warning
// TropicalStormWarning
// TSA 	TSA 	Tsunami Watch
// TsunamiWatch
// TSW 	TSW 	Tsunami Warning
// Tsunami
// VOW 	VOW 	Volcano Warning
// Volcano
// WSA 	ECA 	Extreme Cold Watch
// ExtremeColdWatch
// WSA 	WSA 	Winter Storm Watch
// WinterStormWatch
// WSW 	ECW 	Extreme Cold Warning (Alaska only)
// ExtremeCold
// WSW 	ISW 	Ice Storm Warning
// IceStorm
// WSW 	LEW 	Lake Effect Snow Warning
// LakeEffectSnow
// WSW 	WSW 	Winter Storm Warning
// WinterStorm

pub enum WarnGeophysicalCategory {
    Unknown = 0,
    Earthquake = 1,

    AshfallAdvisory = 2,

    Ashfall = 3,
}
