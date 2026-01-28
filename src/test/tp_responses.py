partially_found = {
    "response": [
        {
            "protocol_version": "1.1",
            "src_ip": "1.2.3.4",
            "te": {
                "av": {
                    "status": {
                        "code": 1004,
                        "label": "NOT_FOUND",
                        "message": "Request could not be found."
                    }
                },
                "features": [
                    "te",
                    "av"
                ],
                "file_type": "zip",
                "md5": "db8d534b4673918ba2bbd58f43d3e4ab",
                "sha1": "b7365b4e1ac4541959df0b240021aa9ca6c3ec62",
                "sha256": "695a76cb55f087ce263368d030fc99dd3bae17784abe4997769ae6d635650228",
                "status": {
                    "code": 1006,
                    "label": "PARTIALLY_FOUND",
                    "message": "The request has been partially served"
                },
                "te": {
                    "blob": {
                        "embedded_data": {
                            "classified_as_zip": False,
                            "contains_embedded_files": True,
                            "contains_macro_and_code": True,
                            "contains_sensitive_links": False,
                            "embedded_file_types": [],
                            "is_file_encrypted": True,
                            "scrubbed_content": []
                        }
                    },
                    "combined_verdict": "Benign",
                    "confidence": 0,
                    "images": [
                        {
                            "id": "5e5de275-a103-4f67-b55b-47532918fa59",
                            "report": {
                                "verdict": "Benign"
                            },
                            "revision": 1,
                            "status": "found"
                        },
                        {
                            "id": "e50e99f3-5963-4573-af9e-e3f4750b55e2",
                            "report": {
                                "verdict": "Benign"
                            },
                            "revision": 1,
                            "status": "found"
                        }
                    ],
                    "score": -2147483648,
                    "severity": 0,
                    "status": {
                        "code": 1001,
                        "label": "FOUND",
                        "message": "We have found your request"
                    }
                }
            }
        }
    ]
}

complete_response ={
    "response": [
        {
            "protocol_version": "1.1",
            "src_ip": "1.2.3.4",
            "te": {
                "av": {
                    "malware_info": {
                        "confidence": 5,
                        "malware_family": 39456,
                        "malware_type": 114,
                        "severity": 4,
                        "signature_name": "Trojan.Win32.Generic.TC.c08eRjyx"
                    },
                    "status": {
                        "code": 1001,
                        "label": "FOUND",
                        "message": "The request has been fully answered."
                    }
                },
                "features": [
                    "te",
                    "av"
                ],
                "file_type": "zip",
                "md5": "4210bfbf83042a6b5eb95ad2f02d2b56",
                "sha1": "14128dacde5103775090310bdf340ce3a5a14be0",
                "sha256": "2820fc5543a0b460245a950ace791d84ce22b9600f5e901a5f470c806dea9231",
                "status": {
                    "code": 1001,
                    "label": "FOUND",
                    "message": "We have found your request"
                },
                "te": {
                    "blob": {
                        "embedded_data": {
                            "classified_as_zip": True,
                            "contains_embedded_files": True,
                            "contains_macro_and_code": True,
                            "contains_sensitive_links": True,
                            "embedded_file_types": [],
                            "is_file_encrypted": True,
                            "scrubbed_content": []
                        }
                    },
                    "combined_verdict": "Malicious",
                    "confidence": 3,
                    "images": [
                        {
                            "id": "5e5de275-a103-4f67-b55b-47532918fa59",
                            "report": {
                                "full_report": "1F3F1CF5-4F00-0E42-A6D1-97D79DC89985",
                                "verdict": "Malicious",
                                "xml_report": "3E4CDB56-E6E3-DC4A-9F8E-999A8E2D15ADE"
                            },
                            "revision": 1,
                            "status": "found"
                        },
                        {
                            "id": "e50e99f3-5963-4573-af9e-e3f4750b55e2",
                            "report": {
                                "full_report": "5167714B-609B-D049-8F9F-F4FDA506BA6F",
                                "verdict": "Malicious",
                                "xml_report": "50912F42-A549-194E-8748-5FEE80EE5655"
                            },
                            "revision": 1,
                            "status": "found"
                        }
                    ],
                    "score": -2147483648,
                    "severity": 4,
                    "status": {
                        "code": 1001,
                        "label": "FOUND",
                        "message": "We have found your request"
                    }
                }
            }
        }
    ]
}

upload_response = {
   "response": [{
       "protocol_version": "1.1",
            "src_ip": "1.2.3.4",
            "te": {
                "av": {
                    "status": {
                        "code": 1002,
                        "label": "UPLOAD_SUCCESS",
                        "message": "The file was uploaded successfully"
                    }
                },
                "features": [
                    "te",
                    "av"
                ],
                "file_name": "surfer.exe.malware_66.zip",
                "file_type": "zip",
                "md5": "0a272994a1b08057f5eacb97c03607df",
                "sha1": "f32cbdd091612d76d3fdb93d93fd07357161f443",
                "sha256": "a84051fa1b012cac84e877101d40b389da67b916cb11f727bc712efd36d779cc",
                "status": {
                    "code": 1002,
                    "label": "UPLOAD_SUCCESS",
                    "message": "The file was uploaded successfully"
                },
                "te": {
                    "images": [
                        {
                            "id": "5e5de275-a103-4f67-b55b-47532918fa59",
                            "report": {
                                "verdict": "unknown"
                            },
                            "revision": 1,
                            "status": "not_found"
                        },
                        {
                            "id": "e50e99f3-5963-4573-af9e-e3f4750b55e2",
                            "report": {
                                "verdict": "unknown"
                            },
                            "revision": 1,
                            "status": "not_found"
                        }
                    ],
                    "status": {
                        "code": 1002,
                        "label": "UPLOAD_SUCCESS",
                        "message": "The file was uploaded successfully"
                    }
                }
            }
        }
    ]
}
