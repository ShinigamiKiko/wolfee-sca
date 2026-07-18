package auth

type Permission string

const (
	ViewPortfolio         Permission = "VIEW_PORTFOLIO"
	PortfolioManagement   Permission = "PORTFOLIO_MANAGEMENT"
	BOMUpload             Permission = "BOM_UPLOAD"
	ViewVulnerability     Permission = "VIEW_VULNERABILITY"
	VulnerabilityAnalysis Permission = "VULNERABILITY_ANALYSIS"
	PolicyManagement      Permission = "POLICY_MANAGEMENT"
	AccessManagement      Permission = "ACCESS_MANAGEMENT"
	SystemConfiguration   Permission = "SYSTEM_CONFIGURATION"
)

func AllPermissions() []Permission {
	return []Permission{
		ViewPortfolio,
		PortfolioManagement,
		BOMUpload,
		ViewVulnerability,
		VulnerabilityAnalysis,
		PolicyManagement,
		AccessManagement,
		SystemConfiguration,
	}
}
