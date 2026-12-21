//
//  HealthCardModel+Extensions.swift
//  SMARTHealthCard
//
//  Created by David Carlson on 1/28/26.
//

import Foundation
import ModelsR4

public extension HealthCardModel {

	var issueDate: Date? {
		healthCardPayload?.issueDate
	}

	var expiresDate: Date? {
		healthCardPayload?.expiresDate
	}

	var issuerName: String {
		guard let iss = healthCardPayload?.iss else { return "Unknown Issuer" }
		return trustManager?.issuerName(iss: iss) ?? URL(string: iss)?.host() ?? iss
	}

	/// FHIR resources from all loaded credentials, in order.
	var fhirResources: [any Resource] {
		payloads.flatMap(\.fhirResources)
	}
}
