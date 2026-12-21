//
//  QRCode.swift
//  SMARTHealthCard
//

import CoreGraphics
import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// QR code rendering shared by health cards and health links.
public enum QRCode {

	/// QR error-correction level.
	public enum CorrectionLevel: String, Sendable {
		case low = "L", medium = "M", quartile = "Q", high = "H"
	}

	/**
	 Render `message` as a QR code.

	 - Parameter scale: pixels per module; images are rendered with nearest-neighbor scaling so they stay sharp.
	 */
	public static func image(for message: String, correctionLevel: CorrectionLevel,
							 scale: CGFloat = 8) -> CGImage? {
		let generator = CIFilter.qrCodeGenerator()
		generator.message = Data(message.utf8)
		generator.correctionLevel = correctionLevel.rawValue
		guard let output = generator.outputImage?
			.transformed(by: CGAffineTransform(scaleX: scale, y: scale)) else { return nil }
		return CIContext().createCGImage(output, from: output.extent)
	}

	/// PNG data for a rendered QR code.
	public static func pngData(for image: CGImage) -> Data? {
		let data = NSMutableData()
		guard let destination = CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil) else {
			return nil
		}
		CGImageDestinationAddImage(destination, image, nil)
		guard CGImageDestinationFinalize(destination) else { return nil }
		return data as Data
	}
}
